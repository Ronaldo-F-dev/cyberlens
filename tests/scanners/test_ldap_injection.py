import respx
from httpx import Response

from cyberlens.scanners.ldap_injection import LDAPInjectionScanner
from tests.conftest import make_ctx


@respx.mock
async def test_ldap_error_signature_detected(http_client):
    def side_effect(request):
        value = request.url.params.get("uid", "")
        if "*)(uid=*))(|(uid=*" in value:
            return Response(200, text="LDAPException: invalid DN syntax")
        return Response(200, text="normal page")

    respx.get(url__regex=r"https://target\.test/lookup.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/lookup?uid=alice")

    output = await LDAPInjectionScanner().run(ctx)

    assert any(f.id.startswith("ldap-injection-") for f in output.findings)


@respx.mock
async def test_no_ldap_injection_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/lookup.*").mock(
        return_value=Response(200, text="normal page")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/lookup?uid=alice")

    output = await LDAPInjectionScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No LDAP injection detected" for c in output.passed_controls)
