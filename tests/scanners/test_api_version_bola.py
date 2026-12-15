import respx
from httpx import Response

from cyberlens.scanners.api_version_bola import ApiVersionBolaScanner
from tests.conftest import make_ctx


@respx.mock
async def test_version_downgrade_bypass_confirmed(http_client):
    respx.get("https://target.test/api/v2/users/42").mock(return_value=Response(403, text="forbidden"))
    respx.get("https://target.test/api/v1/users/42").mock(
        return_value=Response(200, json={"id": 42, "email": "victim@example.com"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/v2/users/42")

    output = await ApiVersionBolaScanner().run(ctx)

    assert len(output.findings) == 1
    finding = output.findings[0]
    assert finding.id == "api-version-bola-confirmed"
    assert finding.cwe == "CWE-863"
    assert "victim@example.com" in finding.evidence


@respx.mock
async def test_no_bypass_when_alternate_version_also_gated(http_client):
    respx.get("https://target.test/api/v2/users/42").mock(return_value=Response(403, text="forbidden"))
    respx.get("https://target.test/api/v1/users/42").mock(return_value=Response(401, text="unauthorized"))
    respx.get("https://target.test/api/users/42").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/v2/users/42")

    output = await ApiVersionBolaScanner().run(ctx)

    assert not output.findings
    assert any("No API version-downgrade bypass" in c.label for c in output.passed_controls)


@respx.mock
async def test_current_version_not_gated_skips_candidate(http_client):
    respx.get("https://target.test/api/v2/users/42").mock(
        return_value=Response(200, json={"id": 42, "email": "public@example.com"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/v2/users/42")

    output = await ApiVersionBolaScanner().run(ctx)

    assert not output.findings
    assert any("No API version-downgrade bypass" in c.label for c in output.passed_controls)


async def test_no_versioned_paths_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/users/42")

    output = await ApiVersionBolaScanner().run(ctx)

    assert not output.findings
    assert any("No versioned API paths discovered" in c.label for c in output.passed_controls)
