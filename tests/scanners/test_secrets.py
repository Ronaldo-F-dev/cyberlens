import respx
from httpx import Response

from cyberlens.scanners.secrets import SecretsScanner
from tests.conftest import make_ctx


@respx.mock
async def test_stripe_key_leak_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, text='{"message":"Invalid API Key provided: sk_test_ABCDEFGHIJKL"}')
    )
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404, text="not found"))

    ctx = make_ctx("https://target.test/", http_client)
    output = await SecretsScanner().run(ctx)

    assert any(f.id == "secrets-leak-stripe-secret-key" for f in output.findings)


@respx.mock
async def test_stack_trace_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, text="Traceback (most recent call last):\n  File ...")
    )
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404, text="not found"))

    ctx = make_ctx("https://target.test/", http_client)
    output = await SecretsScanner().run(ctx)

    assert any(f.id == "secrets-stack-trace-disclosure" for f in output.findings)


@respx.mock
async def test_route_leak_in_error_flagged(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, text="ok"))
    respx.post("https://target.test/api/v1/admin/dashboard").mock(
        return_value=Response(405, text="Cannot POST:/api/v1/admin/dashboard")
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await SecretsScanner().run(ctx)

    assert any(f.id == "secrets-route-leak-in-error" for f in output.findings)


@respx.mock
async def test_clean_response_yields_passed_control(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, text="ok"))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404, text="not found"))

    ctx = make_ctx("https://target.test/", http_client)
    output = await SecretsScanner().run(ctx)

    assert not output.findings
    assert any(c.label.startswith("No obvious secret") for c in output.passed_controls)
