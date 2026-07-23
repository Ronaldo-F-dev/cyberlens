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
    assert "Clickjacking protection" in passed_labels


@respx.mock
async def test_missing_clickjacking_protection_flagged(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-missing-clickjacking-protection" for f in output.findings)


@respx.mock
async def test_csp_frame_ancestors_counts_as_clickjacking_protection(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200, headers={"content-security-policy": "default-src 'self'; frame-ancestors 'self'"}
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert not any(f.id == "headers-missing-clickjacking-protection" for f in output.findings)
    assert any(c.label == "Clickjacking protection" for c in output.passed_controls)


@respx.mock
async def test_invalid_xfo_value_still_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers={"x-frame-options": "ALLOW-FROM https://evil.test"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-missing-clickjacking-protection" for f in output.findings)


@respx.mock
async def test_missing_content_type_options_flagged(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-missing-content-type-options" for f in output.findings)


@respx.mock
async def test_present_content_type_options_passes(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers={"x-content-type-options": "nosniff"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert not any(f.id == "headers-missing-content-type-options" for f in output.findings)
    assert any(c.label == "X-Content-Type-Options" for c in output.passed_controls)


@respx.mock
async def test_cache_control_no_store_missing_on_session_response_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", "session=abc123; Path=/")])
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-missing-cache-control-no-store" for f in output.findings)


@respx.mock
async def test_cache_control_no_store_present_passes(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers=[("set-cookie", "session=abc123; Path=/"), ("cache-control", "no-store")],
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert not any(f.id == "headers-missing-cache-control-no-store" for f in output.findings)
    assert any(c.label == "Cache-Control on session-bearing response" for c in output.passed_controls)


@respx.mock
async def test_no_cookie_skips_cache_control_check(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert not any(f.id == "headers-missing-cache-control-no-store" for f in output.findings)
    assert not any(c.label == "Cache-Control on session-bearing response" for c in output.passed_controls)


@respx.mock
async def test_cookie_missing_samesite_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", "session=abc123; Path=/; HttpOnly; Secure")])
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-cookie-weak-samesite" for f in output.findings)


@respx.mock
async def test_cookie_samesite_none_without_secure_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200, headers=[("set-cookie", "session=abc123; Path=/; HttpOnly; SameSite=None")]
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert any(f.id == "headers-cookie-weak-samesite" for f in output.findings)


@respx.mock
async def test_cookie_strict_samesite_passes(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers=[("set-cookie", "session=abc123; Path=/; HttpOnly; Secure; SameSite=Strict")],
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await HeadersScanner().run(ctx)

    assert not any(f.id == "headers-cookie-weak-samesite" for f in output.findings)
    assert any(c.label == "Cookie SameSite" for c in output.passed_controls)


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
