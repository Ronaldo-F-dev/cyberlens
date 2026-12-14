import respx
from httpx import Response

from cyberlens.core.models import DiscoveredForm, FormField
from cyberlens.scanners.sqli import _BOOLEAN_FALSE, SQLiScanner
from tests.conftest import make_ctx


def _param_value(request, name: str) -> str | None:
    return request.url.params.get(name)


@respx.mock
async def test_error_based_sqli_detected_in_get_param(http_client):
    def side_effect(request):
        value = _param_value(request, "id")
        if value == "'":
            return Response(200, text="You have an error in your SQL syntax near MySQL")
        return Response(200, text="Product page")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await SQLiScanner().run(ctx)

    assert any(f.id.startswith("sqli-error-based-") for f in output.findings)


@respx.mock
async def test_boolean_based_blind_sqli_detected(http_client):
    def side_effect(request):
        value = _param_value(request, "id")
        if value == "' OR '1'='1'-- -" or value == "1":
            return Response(200, text="<html>" + "result " * 200 + "</html>")
        if value == "' OR '1'='2'-- -":
            return Response(200, text="<html>no results</html>")
        return Response(200, text="<html>" + "result " * 200 + "</html>")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await SQLiScanner().run(ctx)

    assert any(f.id.startswith("sqli-boolean-blind-") for f in output.findings)


@respx.mock
async def test_no_injection_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/product.*").mock(
        return_value=Response(200, text="<html>Product page</html>")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await SQLiScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No SQL injection detected" for c in output.passed_controls)


@respx.mock
async def test_post_form_not_tested_without_active_forms(http_client):
    respx.post("https://target.test/search").mock(
        return_value=Response(200, text="You have an error in your SQL syntax near MySQL")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/",
            action="https://target.test/search",
            method="post",
            fields=[FormField(name="q")],
        )
    )

    output = await SQLiScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No injectable parameters found" for c in output.passed_controls)


@respx.mock
async def test_post_form_tested_when_active_forms_enabled(http_client):
    def side_effect(request):
        body = request.content.decode()
        if "%27" in body or "'" in body:  # the raw quote payload, url-encoded in form body
            return Response(200, text="You have an error in your SQL syntax near MySQL")
        return Response(200, text="Search results")

    respx.post("https://target.test/search").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/",
            action="https://target.test/search",
            method="post",
            fields=[FormField(name="q")],
        )
    )

    output = await SQLiScanner().run(ctx)

    assert any(f.id.startswith("sqli-error-based-") for f in output.findings)


@respx.mock
async def test_boolean_based_sqli_verify_reproduces(http_client):
    def side_effect(request):
        value = _param_value(request, "id")
        if value == _BOOLEAN_FALSE:
            return Response(200, text="<html>no results</html>")
        return Response(200, text="<html>" + "result " * 200 + "</html>")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await SQLiScanner().run(ctx)
    finding = next(f for f in output.findings if f.id.startswith("sqli-boolean-blind-"))
    assert finding.verification_status is None

    await SQLiScanner().verify(ctx, finding)

    assert finding.verification_status == "reproduced"
    assert finding.verification_note


@respx.mock
async def test_boolean_based_sqli_verify_not_reproduced(http_client):
    calls = {"n": 0}

    def side_effect(request):
        calls["n"] += 1
        value = _param_value(request, "id")
        # First pass (the scanner's own detection: baseline, error payload, true, false)
        # shows a real true/false difference; the second, independent pass (verify())
        # no longer does — simulating a false positive from page-to-page variation.
        if calls["n"] <= 4:
            if value == _BOOLEAN_FALSE:
                return Response(200, text="<html>no results</html>")
            return Response(200, text="<html>" + "result " * 200 + "</html>")
        return Response(200, text="<html>" + "result " * 200 + "</html>")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await SQLiScanner().run(ctx)
    finding = next(f for f in output.findings if f.id.startswith("sqli-boolean-blind-"))

    await SQLiScanner().verify(ctx, finding)

    assert finding.verification_status == "not_reproduced"
    assert finding.verification_note


@respx.mock
async def test_error_based_sqli_verify_is_a_noop(http_client):
    """The error-based finding has no verify_context (see sqli.py's verify() docstring):
    its own docstring already treats a signature match as high-confidence, so verify()
    leaves it untouched rather than re-probing it."""

    def side_effect(request):
        value = _param_value(request, "id")
        if value == "'":
            return Response(200, text="You have an error in your SQL syntax near MySQL")
        return Response(200, text="Product page")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await SQLiScanner().run(ctx)
    finding = next(f for f in output.findings if f.id.startswith("sqli-error-based-"))

    await SQLiScanner().verify(ctx, finding)

    assert finding.verification_status is None
