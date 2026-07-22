"""Unit tests for StorageScanner's detection logic.

These exercise the pure detection methods directly rather than `run()`,
since `run()` requires a real Playwright Chromium install which may not be
available in every environment (CI, minimal sandboxes). The engine already
handles that gracefully: a scanner exception is caught and recorded as a
non-fatal `ScanResult.errors` entry instead of aborting the scan.
"""

from cyberlens.scanners.base import ScannerOutput
from cyberlens.scanners.storage import StorageScanner
from tests.conftest import make_ctx


def test_sensitive_key_name_in_local_storage_flagged(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    output = ScannerOutput()

    StorageScanner()._check_storage(
        ctx, "localStorage", {"auth_token": "abc.def.ghi", "theme": "dark"}, output
    )

    assert any(f.id == "storage-sensitive-localstorage" for f in output.findings)


def test_secret_pattern_in_session_storage_flagged(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    output = ScannerOutput()

    StorageScanner()._check_storage(
        ctx, "sessionStorage", {"stripeKey": "sk_test_ABCDEFGHIJKL"}, output
    )

    assert any(f.id == "storage-sensitive-sessionstorage" for f in output.findings)


def test_clean_storage_yields_no_findings(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    output = ScannerOutput()

    StorageScanner()._check_storage(ctx, "localStorage", {"theme": "dark", "locale": "en"}, output)

    assert not output.findings


def test_js_readable_session_cookie_flagged(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    output = ScannerOutput()

    StorageScanner()._check_js_readable_auth_cookies(
        ctx,
        "session_id=abc123; theme=dark",
        [{"name": "session_id", "httpOnly": False}, {"name": "theme", "httpOnly": False}],
        output,
    )

    assert any(f.id == "storage-cookie-readable-via-js" for f in output.findings)


def test_no_auth_cookie_names_yields_no_finding(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    output = ScannerOutput()

    StorageScanner()._check_js_readable_auth_cookies(
        ctx, "theme=dark", [{"name": "theme", "httpOnly": False}], output
    )

    assert not output.findings
