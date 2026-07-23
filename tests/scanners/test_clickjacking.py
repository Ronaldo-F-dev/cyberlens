"""Tests for ClickjackingScanner._iframe_rendered's detection logic.

`run()` itself needs a real Playwright browser and is exercised manually
end-to-end instead (see storage.py's docstring for why). These tests cover
the bug found in production: some engines (Firefox) render their own
"this page refused to connect" substitute page *inside* the iframe with
real, non-empty content, which a naive "does the frame have content" check
misreads as a successful embed. Fake frame/page objects stand in for
Playwright's real ones so no browser is needed here.
"""

from unittest.mock import AsyncMock, MagicMock

from cyberlens.scanners.clickjacking import ClickjackingScanner

_TARGET = "https://vibe-and-go-production.up.railway.app/"


def _page_with_frame(frame):
    handle = MagicMock()
    handle.content_frame = AsyncMock(return_value=frame)
    page = MagicMock()
    page.query_selector = AsyncMock(return_value=handle)
    return page


async def test_genuinely_embedded_frame_detected():
    frame = MagicMock(url=_TARGET)
    frame.evaluate = AsyncMock(return_value=True)

    result = await ClickjackingScanner()._iframe_rendered(_page_with_frame(frame), _TARGET)

    assert result is True


async def test_chromium_error_scheme_not_treated_as_embedded():
    frame = MagicMock(url="chrome-error://chromewebdata/")
    frame.evaluate = AsyncMock(return_value=False)

    result = await ClickjackingScanner()._iframe_rendered(_page_with_frame(frame), _TARGET)

    assert result is False


async def test_firefox_blocked_page_with_real_content_not_treated_as_embedded():
    """The actual production bug: Firefox's internal block page has non-empty
    body content ("Nightly Can't Open This Page..."), but frame.url is empty
    since it never actually navigated to the target."""
    frame = MagicMock(url="")
    frame.evaluate = AsyncMock(return_value=True)  # body has content — the block page's own text

    result = await ClickjackingScanner()._iframe_rendered(_page_with_frame(frame), _TARGET)

    assert result is False


async def test_frame_navigated_to_unrelated_origin_not_treated_as_embedded():
    frame = MagicMock(url="https://attacker.invalid/")
    frame.evaluate = AsyncMock(return_value=True)

    result = await ClickjackingScanner()._iframe_rendered(_page_with_frame(frame), _TARGET)

    assert result is False


async def test_no_iframe_element_found_returns_false():
    page = MagicMock()
    page.query_selector = AsyncMock(return_value=None)

    result = await ClickjackingScanner()._iframe_rendered(page, _TARGET)

    assert result is False


async def test_empty_body_on_matching_url_returns_false():
    frame = MagicMock(url=_TARGET)
    frame.evaluate = AsyncMock(return_value=False)

    result = await ClickjackingScanner()._iframe_rendered(_page_with_frame(frame), _TARGET)

    assert result is False
