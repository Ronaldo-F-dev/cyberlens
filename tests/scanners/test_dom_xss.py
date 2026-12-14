"""Test for DomXSSScanner's no-pages short-circuit, which doesn't require a real
browser — same reasoning as test_xss.py: the actual payload-execution path
(`_test_page`, which launches a real browser and checks for script execution) needs a
real Playwright install and is exercised manually end-to-end instead.
"""

from cyberlens.scanners.dom_xss import DomXSSScanner
from tests.conftest import make_ctx


async def test_no_pages_yields_passed_control_without_a_browser(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await DomXSSScanner().run(ctx)

    assert not output.findings
    assert any(
        c.label == "No pages discovered to test for DOM-based XSS" for c in output.passed_controls
    )
