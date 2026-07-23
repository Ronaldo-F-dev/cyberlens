import respx
from httpx import Response

from cyberlens.scanners import crawler as crawler_module
from cyberlens.scanners.crawler import CrawlerScanner, _extract_links_and_forms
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
