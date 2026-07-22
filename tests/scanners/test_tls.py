import datetime

from cyberlens.scanners.tls import TLSScanner, _check_expiry
from tests.conftest import make_ctx


async def test_plaintext_http_flagged(http_client):
    ctx = make_ctx("http://target.test/", http_client)
    output = await TLSScanner().run(ctx)

    assert any(f.id == "tls-plaintext-http" for f in output.findings)


def test_check_expiry_flags_expired_certificate():
    past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)
    finding = _check_expiry(past, "https://target.test")
    assert finding is not None
    assert finding.title == "TLS Certificate Expired"


def test_check_expiry_flags_soon_to_expire_certificate():
    soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=10)
    finding = _check_expiry(soon, "https://target.test")
    assert finding is not None
    assert finding.title == "TLS Certificate Expiring Soon"


def test_check_expiry_ignores_healthy_certificate():
    healthy = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=200)
    assert _check_expiry(healthy, "https://target.test") is None
