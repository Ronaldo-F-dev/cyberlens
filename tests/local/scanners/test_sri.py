from cyberlens.local.base import LocalScanContext
from cyberlens.local.scanners.sri import LocalSRIScanner


async def test_external_script_missing_integrity_flagged(tmp_path):
    page = tmp_path / "index.html"
    page.write_text(
        '<html><head><script src="https://cdn.example.com/lib.js"></script></head></html>'
    )

    ctx = LocalScanContext(root=tmp_path, files=[page])
    output = await LocalSRIScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "local-sri-missing-subresource-integrity")
    assert "cdn.example.com/lib.js" in finding.evidence


async def test_external_script_with_integrity_passes(tmp_path):
    page = tmp_path / "index.html"
    page.write_text(
        '<html><head><script src="https://cdn.example.com/lib.js" '
        'integrity="sha384-abc" crossorigin="anonymous"></script></head></html>'
    )

    ctx = LocalScanContext(root=tmp_path, files=[page])
    output = await LocalSRIScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Subresource Integrity" for c in output.passed_controls)


async def test_local_script_ignored(tmp_path):
    page = tmp_path / "index.html"
    page.write_text('<html><head><script src="/js/app.js"></script></head></html>')

    ctx = LocalScanContext(root=tmp_path, files=[page])
    output = await LocalSRIScanner().run(ctx)

    assert not output.findings
