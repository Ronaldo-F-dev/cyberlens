"""Tests for FileUploadScanner's gating/short-circuit paths and its pure
candidate-URL helper, which don't require a real browser — same reasoning as
test_account_creation.py: the actual upload/fetch path needs a real Playwright
install and is exercised manually end-to-end instead.
"""

from cyberlens.core.models import DiscoveredForm, FormField
from cyberlens.scanners.file_upload import FileUploadScanner, _candidate_file_urls
from tests.conftest import make_ctx


async def test_no_upload_form_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await FileUploadScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No file-upload form discovered" for c in output.passed_controls)


async def test_requires_active_forms(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/upload",
            action="https://target.test/upload",
            method="post",
            fields=[FormField(name="avatar", type="file")],
        )
    )

    output = await FileUploadScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "File-upload form found; upload not tested" for c in output.passed_controls)


def test_candidate_file_urls_scrapes_link_in_html():
    html = '<html><body><a href="/uploads/cyberlens-test-abc.php">your file</a></body></html>'

    urls = _candidate_file_urls(html, "https://target.test/upload", "cyberlens-test-abc.php")

    assert "https://target.test/uploads/cyberlens-test-abc.php" in urls


def test_candidate_file_urls_includes_path_convention_fallbacks():
    urls = _candidate_file_urls("<html></html>", "https://target.test/upload", "cyberlens-test-abc.php")

    assert "https://target.test/uploads/cyberlens-test-abc.php" in urls
    assert "https://target.test/files/cyberlens-test-abc.php" in urls
