import respx
from httpx import Response

from cyberlens.scanners.csp_policy import CSPPolicyScanner
from tests.conftest import make_ctx


@respx.mock
async def test_no_csp_header_passes(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    ctx = make_ctx("https://target.test/", http_client)
    output = await CSPPolicyScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "CSP policy weaknesses not evaluated" for c in output.passed_controls)


@respx.mock
async def test_unsafe_inline_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200, headers={"content-security-policy": "script-src 'self' 'unsafe-inline'"}
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await CSPPolicyScanner().run(ctx)

    assert any(f.id == "csp-unsafe-inline-script" for f in output.findings)


@respx.mock
async def test_unsafe_eval_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200, headers={"content-security-policy": "script-src 'self' 'unsafe-eval'"}
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await CSPPolicyScanner().run(ctx)

    assert any(f.id == "csp-unsafe-eval-script" for f in output.findings)


@respx.mock
async def test_wildcard_source_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers={"content-security-policy": "default-src *"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await CSPPolicyScanner().run(ctx)

    assert any(f.id == "csp-wildcard-script-source" for f in output.findings)


@respx.mock
async def test_restrictive_csp_passes(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers={"content-security-policy": "script-src 'self'"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await CSPPolicyScanner().run(ctx)

    assert not any(
        f.id
        in ("csp-unsafe-inline-script", "csp-unsafe-eval-script", "csp-wildcard-script-source")
        for f in output.findings
    )
    assert any(c.label == "CSP script-src policy" for c in output.passed_controls)


@respx.mock
async def test_static_nonce_reused_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers={"content-security-policy": "script-src 'nonce-ABC123' 'strict-dynamic'"},
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await CSPPolicyScanner().run(ctx)

    assert any(f.id == "csp-static-nonce-reused" for f in output.findings)


@respx.mock
async def test_fresh_nonce_each_request_passes(http_client):
    respx.get("https://target.test/").mock(
        side_effect=[
            Response(
                200,
                headers={"content-security-policy": "script-src 'nonce-AAA111' 'strict-dynamic'"},
            ),
            Response(
                200,
                headers={"content-security-policy": "script-src 'nonce-BBB222' 'strict-dynamic'"},
            ),
        ]
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await CSPPolicyScanner().run(ctx)

    assert not any(f.id == "csp-static-nonce-reused" for f in output.findings)
    assert any(c.label == "CSP nonce freshness" for c in output.passed_controls)
