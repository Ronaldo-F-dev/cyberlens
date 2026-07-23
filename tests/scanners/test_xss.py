"""Test for XSSScanner's no-candidates short-circuit, which doesn't require a
real browser.

The actual payload-execution test (`_test_param`, which launches Chromium
and checks for script execution) needs a real Playwright install and is
exercised manually end-to-end instead — see storage.py's docstring for why
this project doesn't assume Chromium is present in every environment (CI,
sandboxes). Candidate-discovery logic itself is covered in
tests/test_candidates.py, since it's now shared with sqli.py.
"""

from cyberlens.scanners.xss import XSSScanner
from tests.conftest import make_ctx


async def test_no_candidates_yields_passed_control_without_a_browser(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await XSSScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No injectable GET parameters found" for c in output.passed_controls)
