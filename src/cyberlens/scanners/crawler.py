"""Same-origin crawler: discovers pages and forms the way a human clicking
through the site would, instead of only probing a fixed list of known paths.

Renders each page with a real (headless Chromium) browser rather than just
parsing the raw HTTP response. A growing share of sites (React/Vue/Next.js
single-page apps) serve an almost-empty HTML shell — a `<div id="root">`
with no `<a>`/`<form>` tags at all — and build the actual page, every link
and form included, with client-side JavaScript after load. Parsing only the
raw response would report "0 forms found" on such a site even though a
human visiting the same URL sees several: exactly the false negative a user
reported after scanning a React app. Falls back to a plain HTTP GET
(BeautifulSoup on the raw response) if no Playwright browser is installed
at all, so the crawler still does something useful without Playwright —
just without seeing JS-rendered content.

Feeds `ctx.discovered_pages` / `ctx.discovered_forms` (consumed by `xss`) and
`ctx.discovered_endpoints` (consumed by jwt_auth/secrets/websocket). Bounded
by MAX_PAGES/MAX_DEPTH so an authorized scan can't turn into an accidental
crawl-everything/DoS against the target.
"""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from playwright.async_api import async_playwright

from cyberlens.core.models import DiscoveredForm, Finding, FormField, Severity
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

MAX_PAGES = 25
MAX_DEPTH = 3
_NAV_TIMEOUT_MS = 15_000


class CrawlerScanner(BaseScanner):
    name = "crawler"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        base_host = urlparse(ctx.target).netloc

        queue: list[tuple[str, int]] = [(ctx.target, 0)]
        visited: set[str] = set()
        get_forms = 0
        post_forms = 0
        rendered_with_browser = False

        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
                rendered_with_browser = True
            except Exception:
                browser = None

            try:
                while queue and len(visited) < MAX_PAGES:
                    url, depth = queue.pop(0)
                    if url in visited:
                        continue
                    visited.add(url)

                    html = await self._fetch_html(ctx, browser, url)
                    if html is None:
                        continue

                    ctx.discovered_pages.add(url)
                    ctx.discovered_endpoints.add(urlparse(url).path or "/")

                    links, forms = _extract_links_and_forms(html, url, base_host)

                    if depth < MAX_DEPTH:
                        for link in links:
                            if link not in visited:
                                queue.append((link, depth + 1))

                    for form in forms:
                        ctx.discovered_forms.append(form)
                        if form.method == "post":
                            post_forms += 1
                        else:
                            get_forms += 1
            finally:
                if browser is not None:
                    await browser.close()

        rendering_note = (
            "JavaScript-rendered content included (headless Chromium)."
            if rendered_with_browser
            else "No Playwright browser available — only the raw HTML response was "
            "parsed, so JavaScript-rendered links/forms (common in SPAs) may be missing."
        )
        output.findings.append(
            Finding(
                id="crawler-site-map",
                title="Site Map Discovered",
                severity=Severity.INFO,
                description=f"Crawled {len(visited)} page(s) (same-origin, depth <= {MAX_DEPTH}), "
                f"finding {get_forms} GET form(s) and {post_forms} POST form(s). {rendering_note}",
                evidence=f"Visited: {', '.join(sorted(ctx.discovered_pages)[:10])}"
                + (" ..." if len(ctx.discovered_pages) > 10 else ""),
                impact="Informational — the discovered pages/forms feed the xss scanner "
                "(GET-based inputs only; POST forms are listed but not actively submitted, "
                "since submitting an unknown form could trigger real side effects).",
                affected_endpoint=ctx.target,
            )
        )

        return output

    async def _fetch_html(self, ctx: ScanContext, browser, url: str) -> str | None:
        if browser is not None:
            return await self._fetch_via_browser(browser, url)
        return await self._fetch_via_httpx(ctx, url)

    async def _fetch_via_browser(self, browser, url: str) -> str | None:
        try:
            context = await browser.new_context(ignore_https_errors=True)
        except Exception:
            return None

        try:
            page = await context.new_page()
            response = await page.goto(url, timeout=_NAV_TIMEOUT_MS, wait_until="load")
            if response is None or response.status != 200:
                return None
            if "html" not in response.headers.get("content-type", ""):
                return None
            return await page.content()
        except Exception:
            return None
        finally:
            await context.close()

    async def _fetch_via_httpx(self, ctx: ScanContext, url: str) -> str | None:
        try:
            response = await ctx.client.get(url)
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None
        if "html" not in response.headers.get("content-type", ""):
            return None
        return response.text


def _extract_links_and_forms(
    html: str, page_url: str, base_host: str
) -> tuple[list[str], list[DiscoveredForm]]:
    """Parse rendered (or raw) HTML for same-origin links and forms.

    Pure/no I/O — kept separate from the fetch methods above so it can be
    unit-tested directly against plain HTML strings without needing a real
    browser or network mock.
    """
    soup = BeautifulSoup(html, "lxml")

    links: list[str] = []
    for anchor in soup.find_all("a", href=True):
        link = urljoin(page_url, anchor["href"]).split("#", 1)[0]
        parsed = urlparse(link)
        if parsed.scheme not in ("http", "https") or parsed.netloc != base_host:
            continue
        links.append(link)

    forms: list[DiscoveredForm] = []
    for form_tag in soup.find_all("form"):
        method = (form_tag.get("method") or "get").strip().lower()
        action = urljoin(page_url, form_tag.get("action") or page_url)
        fields = [
            FormField(name=field_tag["name"], type=field_tag.get("type", "text"))
            for field_tag in form_tag.find_all(["input", "textarea", "select"])
            if field_tag.get("name")
        ]
        if not fields:
            continue
        forms.append(DiscoveredForm(page_url=page_url, action=action, method=method, fields=fields))

    return links, forms
