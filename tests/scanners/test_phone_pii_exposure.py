import respx
from httpx import Response

from cyberlens.scanners.phone_pii_exposure import (
    PhonePIIExposureScanner,
    _looks_like_phone_number,
)
from tests.conftest import make_ctx


@respx.mock
async def test_multiple_phone_numbers_in_json_list_flagged(http_client):
    respx.get("https://target.test/api/users").mock(
        return_value=Response(
            200,
            json={
                "users": [
                    {"name": "Alice", "phone": "+14155552671"},
                    {"name": "Bob", "phone": "+14155552672"},
                ]
            },
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/users")
    output = await PhonePIIExposureScanner().run(ctx)

    assert any(f.id == "phone-pii-exposure-confirmed" for f in output.findings)
    finding = output.findings[0]
    assert "2 distinct phone number" in finding.evidence
    assert "+14155552671" not in finding.evidence  # masked, not raw
    assert "+14155552672" not in finding.evidence


@respx.mock
async def test_single_phone_number_not_flagged(http_client):
    respx.get("https://target.test/api/contact").mock(
        return_value=Response(200, json={"support_phone": "+14155552671", "email": "x@y.test"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/contact")
    output = await PhonePIIExposureScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No phone-number PII leak detected" for c in output.passed_controls)


@respx.mock
async def test_non_json_response_is_skipped(http_client):
    respx.get("https://target.test/page").mock(
        return_value=Response(200, text="Call us at +1 415 555 2671 or +1 415 555 2672")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/page")
    output = await PhonePIIExposureScanner().run(ctx)

    assert not output.findings


@respx.mock
async def test_non_phone_keys_are_ignored(http_client):
    respx.get("https://target.test/api/orders").mock(
        return_value=Response(
            200,
            json={"orders": [{"order_id": "4155552671"}, {"order_id": "4155552672"}]},
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/orders")
    output = await PhonePIIExposureScanner().run(ctx)

    assert not output.findings


def test_looks_like_phone_number_accepts_e164():
    assert _looks_like_phone_number("+14155552671")


def test_looks_like_phone_number_rejects_short_values():
    assert not _looks_like_phone_number("12345")


def test_looks_like_phone_number_rejects_non_string():
    assert not _looks_like_phone_number(14155552671)


def test_looks_like_phone_number_rejects_too_long_values():
    assert not _looks_like_phone_number("1" * 25)
