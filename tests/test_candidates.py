"""Tests for the GET/POST candidate-discovery helpers shared by xss.py and sqli.py."""

from cyberlens.core.candidates import get_testable_params, inject_param, post_testable_forms
from cyberlens.core.models import DiscoveredForm, FormField
from tests.conftest import make_ctx


def test_get_testable_params_from_query_string(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=hello&page=2")

    candidates = get_testable_params(ctx)

    assert ("q", "https://target.test/search?q=hello&page=2") in candidates
    assert ("page", "https://target.test/search?q=hello&page=2") in candidates


def test_get_testable_params_includes_get_forms_only(http_client):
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

    candidates = get_testable_params(ctx)

    assert ("q", "https://target.test/search") in candidates
    assert not any(name == "username" for name, _ in candidates)


def test_get_testable_params_dedupes_same_param_and_path(http_client):
    """A page's own query string and a GET form pointing at the same path
    both surface param 'q' on /search — that's the same injection point and
    must only be tested (and reported) once."""
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=widgets")
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/",
            action="https://target.test/search",
            method="get",
            fields=[FormField(name="q")],
        )
    )

    candidates = get_testable_params(ctx)

    assert candidates.count(("q", "https://target.test/search?q=widgets")) == 1
    assert not any(c == ("q", "https://target.test/search") for c in candidates)
    assert len(candidates) == 1


def test_post_testable_forms_empty_by_default(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/",
            action="https://target.test/login",
            method="post",
            fields=[FormField(name="username")],
        )
    )

    assert post_testable_forms(ctx) == []


def test_post_testable_forms_returned_when_active_forms_enabled(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    form = DiscoveredForm(
        page_url="https://target.test/",
        action="https://target.test/login",
        method="post",
        fields=[FormField(name="username")],
    )
    ctx.discovered_forms.append(form)

    assert post_testable_forms(ctx) == [form]


def test_inject_param_adds_new_param():
    url = inject_param("https://target.test/search", "q", "<payload>")
    assert "q=" in url
    assert "%3Cpayload%3E" in url


def test_inject_param_overrides_existing_param():
    url = inject_param("https://target.test/search?q=hello&page=2", "q", "PAYLOAD")
    assert "page=2" in url
    assert "PAYLOAD" in url
    assert "hello" not in url
