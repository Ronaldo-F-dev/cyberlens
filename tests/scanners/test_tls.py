import datetime

from cyberlens.scanners.tls import TLSScanner, _check_expiry, _check_weak_cipher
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


def test_check_weak_cipher_flags_rc4():
    finding = _check_weak_cipher("ECDHE-RSA-RC4-SHA", "https://target.test")
    assert finding is not None
    assert finding.id == "tls-weak-cipher"


def test_check_weak_cipher_flags_3des():
    finding = _check_weak_cipher("DES-CBC3-SHA", "https://target.test")
    assert finding is not None


def test_check_weak_cipher_ignores_strong_cipher():
    assert _check_weak_cipher("TLS_AES_256_GCM_SHA384", "https://target.test") is None
    assert _check_weak_cipher("ECDHE-RSA-AES256-GCM-SHA384", "https://target.test") is None
