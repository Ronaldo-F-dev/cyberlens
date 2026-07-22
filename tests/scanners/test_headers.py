import respx
from httpx import Response

from cyberlens.scanners.headers import HeadersScanner
from tests.conftest import make_ctx


@respx.mock
async def test_missing_security_headers_flagged(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    finding_ids = {f.id for f in output.findings}
    assert "headers-missing-content-security-policy" in finding_ids
    assert "headers-missing-permissions-policy" in finding_ids


@respx.mock
async def test_present_headers_recorded_as_passed(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers={
                "strict-transport-security": "max-age=63072000",
                "x-frame-options": "SAMEORIGIN",
                "x-content-type-options": "nosniff",
                "referrer-policy": "no-referrer",
            },
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    passed_labels = {c.label for c in output.passed_controls}
    assert "HSTS" in passed_labels
    assert "X-Frame-Options" in passed_labels


@respx.mock
async def test_x_powered_by_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers={"x-powered-by": "Express"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-x-powered-by" for f in output.findings)
    assert ctx.tech_fingerprint["x_powered_by"] == "Express"


@respx.mock
async def test_cors_wildcard_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers={"access-control-allow-origin": "*", "access-control-allow-credentials": "true"},
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-cors-misconfiguration" for f in output.findings)


@respx.mock
async def test_insecure_cookie_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", "session=abc123; Path=/")])
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-insecure-cookies" for f in output.findings)


@respx.mock
async def test_secure_cookie_passes(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200, headers=[("set-cookie", "session=abc123; Path=/; HttpOnly; Secure")]
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert not any(f.id == "headers-insecure-cookies" for f in output.findings)
    assert any(c.label == "Secure cookies" for c in output.passed_controls)
