import respx
from httpx import Response

from cyberlens.scanners import crawler as crawler_module
from cyberlens.scanners.crawler import CrawlerScanner, _extract_links_and_forms, _observe_get_request
from tests.conftest import make_ctx

_HTML_HEADERS = {"content-type": "text/html"}


class _FakeChromium:
    async def launch(self, headless=True):
        raise RuntimeError("no browser installed in this test environment")


class _FakePlaywrightCM:
    chromium = _FakeChromium()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False


def _fake_async_playwright():
    return _FakePlaywrightCM()


# --- Pure parsing logic (_extract_links_and_forms): no browser/network needed ---


def test_extract_links_follows_same_origin_only():
    html = """
    <html><body>
        <a href="/about">About</a>
        <a href="https://other.test/evil">External</a>
    </body></html>
    """
    links, forms = _extract_links_and_forms(html, "https://target.test/", "target.test")

    assert "https://target.test/about" in links
    assert not any("other.test" in link for link in links)
    assert forms == []


def test_extract_forms_get_and_post():
    html = """
    <html><body>
        <form method="get" action="/search"><input name="q"></form>
        <form method="post" action="/login"><input name="username"><input name="password"></form>
    </body></html>
    """
    _, forms = _extract_links_and_forms(html, "https://target.test/", "target.test")

    methods = {(f.method, f.action) for f in forms}
    assert ("get", "https://target.test/search") in methods
    assert ("post", "https://target.test/login") in methods


def test_extract_forms_ignores_fields_without_a_name():
    html = '<html><body><form method="post" action="/x"><input type="submit"></form></body></html>'
    _, forms = _extract_links_and_forms(html, "https://target.test/", "target.test")

    assert forms == []


def test_extract_form_tag_with_nameless_placeholder_only_inputs():
    """Real-world regression: a Vue app's login <form> with v-model-bound
    inputs that have NO name attribute at all, only a placeholder — matches
    229langues.bj's actual rendered markup. Requiring `name` here (as the
    <form>-tag path originally did) silently treated the entire form as
    empty and skipped it."""
    html = """
    <html><body>
        <form class="space-y-6">
            <input type="email" required placeholder="votre@email.com">
            <input type="password" required placeholder="********">
            <button type="submit">Se connecter</button>
        </form>
    </body></html>
    """
    _, forms = _extract_links_and_forms(html, "https://target.test/login", "target.test")

    assert len(forms) == 1
    assert forms[0].inferred is False
    assert forms[0].method == "post"
    fields_by_name = {f.name: f for f in forms[0].fields}
    assert fields_by_name["votre@email.com"].selector == '[placeholder="votre@email.com"]'
    assert fields_by_name["********"].type == "password"


def test_form_tag_with_password_and_no_method_attribute_guessed_as_post():
    """Real-world regression: a form's own <form> tag frequently has no
    `method` attribute at all when a JS framework intercepts its submit
    event entirely (fetch/XHR call decides the real method) — trusting
    HTML/HTTP's technical GET default there is misleading for anything
    that's clearly a login/register-style form."""
    html = """
    <html><body>
        <form><input name="email" type="email"><input name="password" type="password"></form>
    </body></html>
    """
    _, forms = _extract_links_and_forms(html, "https://target.test/login", "target.test")
    assert forms[0].method == "post"


def test_form_tag_without_password_and_no_method_defaults_to_get():
    """No password field is a weaker signal — default to the HTML/HTTP
    spec's own GET default rather than guessing, since a lone text/email
    field could plausibly be a GET-based search/filter form."""
    html = '<html><body><form><input name="q" type="text"></form></body></html>'
    _, forms = _extract_links_and_forms(html, "https://target.test/search", "target.test")
    assert forms[0].method == "get"


def test_form_tag_explicit_method_attribute_always_respected():
    html = '<html><body><form method="get"><input name="email" type="email"><input name="password" type="password"></form></body></html>'
    _, forms = _extract_links_and_forms(html, "https://target.test/login", "target.test")
    assert forms[0].method == "get"


def test_extract_infers_form_from_loose_password_input_without_form_tag():
    """Common in JS SPAs: a login UI with no <form> element at all — the
    button's onClick handler fires a fetch()/XHR call instead of a native
    submit. The report should still surface this as a candidate form."""
    html = """
    <html><body>
        <div class="login-box">
            <input name="email" type="email" placeholder="Email">
            <input name="password" type="password" placeholder="Password">
            <button type="button">Se connecter</button>
        </div>
    </body></html>
    """
    _, forms = _extract_links_and_forms(html, "https://target.test/login", "target.test")

    assert len(forms) == 1
    assert forms[0].inferred is True
    assert forms[0].action == "https://target.test/login"
    assert forms[0].method == "post"
    field_names = {f.name for f in forms[0].fields}
    assert field_names == {"email", "password"}


def test_extract_ignores_single_loose_text_input_without_password():
    """A single loose text input (e.g. a newsletter box or search field) is
    not enough signal to call it a login/register form — avoid false
    positives that would make every page with a search box look like one."""
    html = '<html><body><input name="q" type="text"></body></html>'
    _, forms = _extract_links_and_forms(html, "https://target.test/", "target.test")

    assert forms == []


def test_extract_infers_form_from_nameless_inputs_via_id():
    """React/Vue controlled inputs very commonly have no `name` attribute at
    all — only requiring `name` would silently miss them entirely."""
    html = """
    <html><body>
        <input id="email-field" type="email">
        <input id="password-field" type="password">
        <button type="button">Register</button>
    </body></html>
    """
    _, forms = _extract_links_and_forms(html, "https://target.test/register", "target.test")

    assert len(forms) == 1
    assert forms[0].inferred is True
    fields_by_name = {f.name: f for f in forms[0].fields}
    assert fields_by_name["email-field"].selector == "#email-field"
    assert fields_by_name["password-field"].selector == "#password-field"


def test_extract_infers_form_from_nameless_inputs_via_placeholder():
    html = """
    <html><body>
        <input placeholder="Email address" type="email">
        <input placeholder="Password" type="password">
        <button type="button">S'inscrire</button>
    </body></html>
    """
    _, forms = _extract_links_and_forms(html, "https://target.test/register", "target.test")

    assert len(forms) == 1
    fields_by_name = {f.name: f for f in forms[0].fields}
    assert fields_by_name["Email address"].selector == '[placeholder="Email address"]'


def test_extract_ignores_completely_unidentifiable_inputs():
    """An input with no name/id/placeholder/aria-label can't be targeted by
    any selector — must be skipped, not crash."""
    html = '<html><body><input type="text"><input type="password"></body></html>'
    _, forms = _extract_links_and_forms(html, "https://target.test/", "target.test")

    assert forms == []


def test_extract_form_tag_fields_have_no_selector_override():
    """Fields captured from a real <form> tag always have a `name` (that's
    what makes native form-urlencoded submission work at all), so no
    selector override is needed — locating by [name=...] is reliable."""
    html = '<html><body><form method="post" action="/login"><input name="password" type="password"></form></body></html>'
    _, forms = _extract_links_and_forms(html, "https://target.test/", "target.test")

    assert forms[0].fields[0].selector is None


def test_extract_prefers_real_form_fields_over_loose_duplicates():
    """Inputs already inside a <form> must not also be counted as loose/inferred."""
    html = """
    <html><body>
        <form method="post" action="/login">
            <input name="email" type="email">
            <input name="password" type="password">
        </form>
    </body></html>
    """
    _, forms = _extract_links_and_forms(html, "https://target.test/", "target.test")

    assert len(forms) == 1
    assert forms[0].inferred is False


def test_extract_links_and_forms_sees_client_rendered_content():
    """The whole point of rendering with a browser: content a JS framework
    injects into the DOM after load must be visible too, same as content
    that was in the raw server response."""
    html = """
    <html><body id="root">
        <nav><a href="/dashboard">Dashboard</a></nav>
        <form method="post" action="/api/register">
            <input name="email"><input name="password">
        </form>
    </body></html>
    """
    links, forms = _extract_links_and_forms(html, "https://target.test/", "target.test")

    assert "https://target.test/dashboard" in links
    assert any(f.action == "https://target.test/api/register" for f in forms)


# --- run() via the httpx fallback path (deterministic: no real browser needed) ---


@respx.mock
async def test_crawler_falls_back_to_httpx_without_browser(http_client, monkeypatch):
    monkeypatch.setattr(crawler_module, "async_playwright", _fake_async_playwright)

    home = """
    <html><body>
        <a href="/about">About</a>
        <form method="post" action="/login"><input name="username"><input name="password"></form>
    </body></html>
    """
    about = "<html><body>About us</body></html>"

    respx.get("https://target.test/").mock(return_value=Response(200, text=home, headers=_HTML_HEADERS))
    respx.get("https://target.test/about").mock(
        return_value=Response(200, text=about, headers=_HTML_HEADERS)
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await CrawlerScanner().run(ctx)

    assert "https://target.test/" in ctx.discovered_pages
    assert "https://target.test/about" in ctx.discovered_pages
    assert any(f.action == "https://target.test/login" for f in ctx.discovered_forms)

    finding = next(f for f in output.findings if f.id == "crawler-site-map")
    assert "No Playwright browser available" in finding.description


@respx.mock
async def test_crawler_httpx_fallback_skips_non_html_responses(http_client, monkeypatch):
    monkeypatch.setattr(crawler_module, "async_playwright", _fake_async_playwright)

    respx.get("https://target.test/").mock(
        return_value=Response(200, json={"ok": True}, headers={"content-type": "application/json"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    await CrawlerScanner().run(ctx)

    assert not ctx.discovered_pages


# --- _observe_get_request: pure function, no browser/network needed ---


class _FakeRequest:
    def __init__(self, method: str, resource_type: str, url: str):
        self.method = method
        self.resource_type = resource_type
        self.url = url


def test_observe_get_request_records_xhr_and_fetch_get_requests(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    _observe_get_request(ctx, _FakeRequest("GET", "xhr", "https://api.target.test/orders/1"))
    _observe_get_request(ctx, _FakeRequest("GET", "fetch", "https://api.target.test/orders/2"))

    assert ctx.observed_get_requests == [
        "https://api.target.test/orders/1",
        "https://api.target.test/orders/2",
    ]


def test_observe_get_request_ignores_non_get_and_non_api_requests(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    _observe_get_request(ctx, _FakeRequest("POST", "xhr", "https://api.target.test/orders"))
    _observe_get_request(ctx, _FakeRequest("GET", "image", "https://target.test/logo.png"))
    _observe_get_request(ctx, _FakeRequest("GET", "document", "https://target.test/"))

    assert ctx.observed_get_requests == []


def test_observe_get_request_dedupes_same_url(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    request = _FakeRequest("GET", "xhr", "https://api.target.test/orders/1")

    _observe_get_request(ctx, request)
    _observe_get_request(ctx, request)

    assert ctx.observed_get_requests == ["https://api.target.test/orders/1"]


def test_observe_get_request_respects_cap(http_client, monkeypatch):
    monkeypatch.setattr(crawler_module, "_MAX_OBSERVED_GET_REQUESTS", 2)
    ctx = make_ctx("https://target.test/", http_client)

    for i in range(5):
        _observe_get_request(ctx, _FakeRequest("GET", "xhr", f"https://api.target.test/orders/{i}"))

    assert len(ctx.observed_get_requests) == 2


def test_observe_get_request_swallows_a_broken_request_object(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    class _BrokenRequest:
        @property
        def method(self):
            raise RuntimeError("boom")

    _observe_get_request(ctx, _BrokenRequest())  # must not raise

    assert ctx.observed_get_requests == []
