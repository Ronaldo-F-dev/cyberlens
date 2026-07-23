import respx
from httpx import Response

from cyberlens.scanners.sri import SRIScanner
from tests.conftest import make_ctx


@respx.mock
async def test_external_script_missing_integrity_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers={"content-type": "text/html"},
            text='<html><head>'
            '<script src="https://cdn.example.com/lib.js"></script>'
            '</head><body></body></html>',
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await SRIScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "sri-missing-subresource-integrity")
    assert "cdn.example.com/lib.js" in finding.evidence


@respx.mock
async def test_external_script_with_integrity_passes(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers={"content-type": "text/html"},
            text='<html><head>'
            '<script src="https://cdn.example.com/lib.js" '
            'integrity="sha384-abc123" crossorigin="anonymous"></script>'
            '</head><body></body></html>',
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await SRIScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Subresource Integrity" for c in output.passed_controls)


@respx.mock
async def test_same_origin_script_ignored(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers={"content-type": "text/html"},
            text='<html><head><script src="/js/app.js"></script></head><body></body></html>',
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await SRIScanner().run(ctx)

    assert not output.findings
    assert any(
        c.label == "Subresource Integrity" and "No externally-hosted" in c.detail
        for c in output.passed_controls
    )


@respx.mock
async def test_external_stylesheet_missing_integrity_flagged(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(
            200,
            headers={"content-type": "text/html"},
            text='<html><head>'
            '<link rel="stylesheet" href="https://fonts.example.com/style.css">'
            '</head><body></body></html>',
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await SRIScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "sri-missing-subresource-integrity")
    assert "fonts.example.com/style.css" in finding.evidence


@respx.mock
async def test_checks_discovered_pages_too(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers={"content-type": "text/html"}, text="<html></html>")
    )
    respx.get("https://target.test/about").mock(
        return_value=Response(
            200,
            headers={"content-type": "text/html"},
            text='<html><head><script src="https://cdn.example.com/lib.js"></script></head></html>',
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/about")
    output = await SRIScanner().run(ctx)

    assert any(f.id == "sri-missing-subresource-integrity" for f in output.findings)
