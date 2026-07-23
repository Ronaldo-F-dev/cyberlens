import respx
from httpx import Response

from cyberlens.scanners.command_injection import CommandInjectionScanner
from tests.conftest import make_ctx


@respx.mock
async def test_command_output_reflected_flagged(http_client):
    def side_effect(request):
        value = request.url.params.get("q", "")
        if "id" in value and (";" in value or "|" in value or "`" in value or "$(" in value):
            return Response(200, text="uid=33(www-data) gid=33(www-data) groups=33(www-data)")
        return Response(200, text="normal page")

    respx.get(url__regex=r"https://target\.test/search.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=widgets")

    output = await CommandInjectionScanner().run(ctx)

    assert any(f.id.startswith("command-injection-confirmed-") for f in output.findings)


@respx.mock
async def test_shell_error_signature_flagged(http_client):
    def side_effect(request):
        value = request.url.params.get("q", "")
        if "cyberlens_nonexistent_cmd" in value:
            return Response(200, text="sh: 1: cyberlens_nonexistent_cmd_9f3a1: not found")
        return Response(200, text="normal page")

    respx.get(url__regex=r"https://target\.test/search.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=widgets")

    output = await CommandInjectionScanner().run(ctx)

    assert any(f.id.startswith("command-injection-error-") for f in output.findings)


@respx.mock
async def test_no_command_injection_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/search.*").mock(
        return_value=Response(200, text="normal page")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=widgets")

    output = await CommandInjectionScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No OS command injection detected" for c in output.passed_controls)
