import respx
from httpx import Response

from cyberlens.scanners.discovery import DiscoveryScanner
from tests.conftest import make_ctx

_SAFE_OPTIONS_MOCK = ("OPTIONS", "https://target.test/", {"allow": "GET, HEAD, POST"})


def _mock_options(allow: str = "GET, HEAD, POST") -> None:
    respx.request("OPTIONS", "https://target.test/").mock(
        return_value=Response(200, headers={"allow": allow})
    )


@respx.mock
async def test_exposed_swagger_path_flagged(http_client):
    respx.get("https://target.test/docs").mock(
        return_value=Response(200, text="<title>Swagger UI</title>")
    )
    respx.get(url__regex=r"https://target\.test/(?!docs$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    _mock_options()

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
    _mock_options()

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
    _mock_options()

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
    _mock_options()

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
    _mock_options()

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
    _mock_options()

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
    _mock_options()

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-trace-method-enabled" for f in output.findings)


@respx.mock
async def test_dangerous_http_methods_flagged(http_client):
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    _mock_options(allow="GET, POST, PUT, DELETE")

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-dangerous-http-methods" for f in output.findings)


@respx.mock
async def test_safe_http_methods_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    _mock_options(allow="GET, HEAD, POST")

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert not any(f.id == "discovery-dangerous-http-methods" for f in output.findings)
    assert any(c.label == "No dangerous HTTP methods advertised" for c in output.passed_controls)


@respx.mock
async def test_robots_txt_disclosure_flagged(http_client):
    respx.get("https://target.test/robots.txt").mock(
        return_value=Response(200, text="User-agent: *\nDisallow: /admin\nDisallow: /internal-api\nDisallow: /\n")
    )
    respx.get(url__regex=r"https://target\.test/(?!robots\.txt$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    _mock_options()

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "discovery-robots-txt-disclosure")
    assert "/admin" in finding.evidence
    assert "/internal-api" in finding.evidence
    assert "/admin" in ctx.discovered_endpoints


@respx.mock
async def test_lockfile_exposure_flagged(http_client):
    respx.get("https://target.test/package-lock.json").mock(
        return_value=Response(200, text='{"name": "app", "lockfileVersion": 3, "packages": {}}')
    )
    respx.get(url__regex=r"https://target\.test/(?!package-lock\.json$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    _mock_options()

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-exposed-package-lock.json" for f in output.findings)


@respx.mock
async def test_actuator_env_exposure_flagged(http_client):
    respx.get("https://target.test/actuator/env").mock(
        return_value=Response(200, text='{"activeProfiles": ["prod"], "propertySources": []}')
    )
    respx.get(url__regex=r"https://target\.test/(?!actuator/env$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    _mock_options()

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-exposed-actuator-env" for f in output.findings)


@respx.mock
async def test_actuator_heapdump_exposure_flagged(http_client):
    respx.get("https://target.test/actuator/heapdump").mock(
        return_value=Response(200, content=b"JAVA PROFILE 1.0.2" + b"\x00" * 100)
    )
    respx.get(url__regex=r"https://target\.test/(?!actuator/heapdump$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    _mock_options()

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-exposed-actuator-heapdump" for f in output.findings)


@respx.mock
async def test_database_backup_file_exposure_flagged(http_client):
    respx.get("https://target.test/backup.sql").mock(
        return_value=Response(200, text="-- MySQL dump\nCREATE TABLE users (...);\nINSERT INTO users VALUES (...);")
    )
    respx.get(url__regex=r"https://target\.test/(?!backup\.sql$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    _mock_options()

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-exposed-backup.sql" for f in output.findings)
