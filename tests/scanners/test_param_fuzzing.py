import respx
from httpx import Response

from cyberlens.scanners.param_fuzzing import ParamFuzzingScanner
from tests.conftest import make_ctx


@respx.mock
async def test_server_error_on_malformed_input_flagged(http_client):
    def side_effect(request):
        value = request.url.params.get("id", "")
        if value == "A" * 5000:
            return Response(500, text="Internal Server Error")
        return Response(200, text="normal page")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await ParamFuzzingScanner().run(ctx)

    finding = next(f for f in output.findings if f.id.startswith("param-fuzzing-server-error-"))
    assert "500" in finding.evidence


@respx.mock
async def test_stack_trace_disclosure_increases_severity(http_client):
    def side_effect(request):
        value = request.url.params.get("id", "")
        if value == "-1":
            return Response(500, text="Traceback (most recent call last):\n  File ...")
        return Response(200, text="normal page")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await ParamFuzzingScanner().run(ctx)

    finding = next(f for f in output.findings if f.id.startswith("param-fuzzing-server-error-"))
    assert "stack-trace marker" in finding.evidence
    assert finding.cvss_score == 6.5


@respx.mock
async def test_no_input_validation_issues_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/product.*").mock(
        return_value=Response(200, text="<html>Product page</html>")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await ParamFuzzingScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No input validation issues found" for c in output.passed_controls)


@respx.mock
async def test_baseline_already_erroring_not_flagged(http_client):
    """If the endpoint 500s even for a benign value, that's a different (pre-existing)
    problem — not something the fuzz payload itself triggered."""
    respx.get(url__regex=r"https://target\.test/product.*").mock(
        return_value=Response(500, text="always broken")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await ParamFuzzingScanner().run(ctx)

    assert not any(f.id.startswith("param-fuzzing-server-error-") for f in output.findings)


@respx.mock
async def test_no_candidates_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await ParamFuzzingScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No parameters found to fuzz" for c in output.passed_controls)
