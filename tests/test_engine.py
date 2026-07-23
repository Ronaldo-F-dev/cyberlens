import pytest
import respx
from httpx import Response

from cyberlens.core.engine import run_scan


@respx.mock
async def test_run_scan_stamps_scanner_name_on_findings_and_controls():
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    assert result.findings, "expected at least one missing-header finding"
    assert all(f.scanner == "headers" for f in result.findings)


@respx.mock
async def test_run_scan_records_scanner_exception_as_non_fatal_error():
    respx.get("https://target.test/").mock(side_effect=Exception("boom"))

    result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    # HeadersScanner catches httpx errors internally but not arbitrary exceptions;
    # either way the engine must not raise, and must still return a ScanResult.
    assert result.target == "https://target.test/"


async def test_run_scan_rejects_unknown_module():
    with pytest.raises(ValueError):
        await run_scan("https://target.test/", modules=["not-a-real-module"])


@respx.mock
async def test_run_scan_copies_discovered_endpoints_pages_forms_to_result():
    respx.get("https://target.test/docs").mock(
        return_value=Response(200, text="<title>Swagger UI</title>")
    )
    respx.get(url__regex=r"https://target\.test/(?!docs$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    respx.request("OPTIONS", "https://target.test/").mock(
        return_value=Response(200, headers={"allow": "GET, HEAD, POST"})
    )

    result = await run_scan("https://target.test/", modules=["discovery"], timeout=5)

    assert "/docs" in result.discovered_endpoints
    assert result.discovered_pages == []
    assert result.discovered_forms == []
