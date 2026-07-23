"""Tests for XSSScanner's pure logic (candidate discovery, param injection) and
the no-candidates short-circuit, which don't require a real browser.

`_test_param` (the part that actually launches Chromium and checks for
script execution) needs a real Playwright install and is exercised manually
end-to-end instead — see storage.py's tests/docstring for why this project
doesn't assume Chromium is present in every environment (CI, sandboxes).
"""

from cyberlens.core.models import DiscoveredForm, FormField
from cyberlens.scanners.xss import XSSScanner, _build_candidates, _inject_param
from tests.conftest import make_ctx


def test_build_candidates_from_query_params(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=hello&page=2")

    candidates = _build_candidates(ctx)

    assert ("q", "https://target.test/search?q=hello&page=2") in candidates
    assert ("page", "https://target.test/search?q=hello&page=2") in candidates


def test_build_candidates_includes_get_forms_only(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/",
            action="https://target.test/search",
            method="get",
            fields=[FormField(name="q")],
        )
    )
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/",
            action="https://target.test/login",
            method="post",
            fields=[FormField(name="username")],
        )
    )

    candidates = _build_candidates(ctx)

    assert ("q", "https://target.test/search") in candidates
    assert not any(name == "username" for name, _ in candidates)


def test_inject_param_adds_new_param():
    url = _inject_param("https://target.test/search", "q", "<payload>")
    assert "q=" in url
    assert "%3Cpayload%3E" in url


def test_inject_param_overrides_existing_param():
    url = _inject_param("https://target.test/search?q=hello&page=2", "q", "PAYLOAD")
    assert "page=2" in url
    assert "PAYLOAD" in url
    assert "hello" not in url


async def test_no_candidates_yields_passed_control_without_a_browser(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await XSSScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No injectable GET parameters found" for c in output.passed_controls)
