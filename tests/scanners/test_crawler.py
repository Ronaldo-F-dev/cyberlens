import respx
from httpx import Response

from cyberlens.scanners.crawler import CrawlerScanner
from tests.conftest import make_ctx

_HTML_HEADERS = {"content-type": "text/html"}


@respx.mock
async def test_crawler_follows_same_origin_links(http_client):
    home = """
    <html><body>
        <a href="/about">About</a>
        <a href="https://other.test/evil">External</a>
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
    assert not any("other.test" in p for p in ctx.discovered_pages)
    assert any(f.id == "crawler-site-map" for f in output.findings)


@respx.mock
async def test_crawler_extracts_get_and_post_forms(http_client):
    home = """
    <html><body>
        <form method="get" action="/search"><input name="q"></form>
        <form method="post" action="/login"><input name="username"><input name="password"></form>
    </body></html>
    """
    respx.get("https://target.test/").mock(return_value=Response(200, text=home, headers=_HTML_HEADERS))

    ctx = make_ctx("https://target.test/", http_client)
    await CrawlerScanner().run(ctx)

    methods = {(f.method, f.action) for f in ctx.discovered_forms}
    assert ("get", "https://target.test/search") in methods
    assert ("post", "https://target.test/login") in methods


@respx.mock
async def test_crawler_skips_non_html_responses(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, json={"ok": True}, headers={"content-type": "application/json"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    await CrawlerScanner().run(ctx)

    assert not ctx.discovered_pages
