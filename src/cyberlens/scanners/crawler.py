"""Same-origin crawler: discovers pages and forms the way a human clicking
through the site would, instead of only probing a fixed list of known paths.

Feeds `ctx.discovered_pages` / `ctx.discovered_forms` (consumed by `xss`) and
`ctx.discovered_endpoints` (consumed by jwt_auth/secrets/websocket). Bounded
by MAX_PAGES/MAX_DEPTH so an authorized scan can't turn into an accidental
crawl-everything/DoS against the target.
"""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from cyberlens.core.models import DiscoveredForm, Finding, FormField, Severity
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

MAX_PAGES = 25
MAX_DEPTH = 3


class CrawlerScanner(BaseScanner):
    name = "crawler"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        base_host = urlparse(ctx.target).netloc

        queue: list[tuple[str, int]] = [(ctx.target, 0)]
        visited: set[str] = set()
        get_forms = 0
        post_forms = 0

        while queue and len(visited) < MAX_PAGES:
            url, depth = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)

            try:
                response = await ctx.client.get(url)
            except httpx.HTTPError:
                continue
            if response.status_code != 200:
                continue
            if "html" not in response.headers.get("content-type", ""):
                continue

            ctx.discovered_pages.add(url)
            ctx.discovered_endpoints.add(urlparse(url).path or "/")

            soup = BeautifulSoup(response.text, "lxml")

            if depth < MAX_DEPTH:
                for anchor in soup.find_all("a", href=True):
                    link = urljoin(url, anchor["href"]).split("#", 1)[0]
                    parsed = urlparse(link)
                    if parsed.scheme not in ("http", "https") or parsed.netloc != base_host:
                        continue
                    if link not in visited:
                        queue.append((link, depth + 1))

            for form_tag in soup.find_all("form"):
                method = (form_tag.get("method") or "get").strip().lower()
                action = urljoin(url, form_tag.get("action") or url)
                fields = [
                    FormField(name=field_tag["name"], type=field_tag.get("type", "text"))
                    for field_tag in form_tag.find_all(["input", "textarea", "select"])
                    if field_tag.get("name")
                ]
                if not fields:
                    continue
                ctx.discovered_forms.append(
                    DiscoveredForm(page_url=url, action=action, method=method, fields=fields)
                )
                if method == "post":
                    post_forms += 1
                else:
                    get_forms += 1

        output.findings.append(
            Finding(
                id="crawler-site-map",
                title="Site Map Discovered",
                severity=Severity.INFO,
                description=f"Crawled {len(visited)} page(s) (same-origin, depth <= {MAX_DEPTH}), "
                f"finding {get_forms} GET form(s) and {post_forms} POST form(s).",
                evidence=f"Visited: {', '.join(sorted(ctx.discovered_pages)[:10])}"
                + (" ..." if len(ctx.discovered_pages) > 10 else ""),
                impact="Informational — the discovered pages/forms feed the xss scanner "
                "(GET-based inputs only; POST forms are listed but not actively submitted, "
                "since submitting an unknown form could trigger real side effects).",
                affected_endpoint=ctx.target,
            )
        )

        return output
