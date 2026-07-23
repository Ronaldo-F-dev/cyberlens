from unittest.mock import patch

from cyberlens.scanners import email_security as email_security_module
from cyberlens.scanners.email_security import EmailSecurityScanner
from tests.conftest import make_ctx


def _txt_map(mapping: dict[str, list[str]]):
    def fake_query_txt(name: str) -> list[str]:
        return mapping.get(name, [])

    return fake_query_txt


async def test_missing_spf_flagged(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    with patch.object(email_security_module, "_query_txt", _txt_map({})):
        output = await EmailSecurityScanner().run(ctx)

    assert any(f.id == "email-missing-spf" for f in output.findings)


async def test_spf_allow_all_flagged(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    records = {"target.test": ["v=spf1 include:_spf.example.com +all"]}
    with patch.object(email_security_module, "_query_txt", _txt_map(records)):
        output = await EmailSecurityScanner().run(ctx)

    assert any(f.id == "email-spf-allows-all" for f in output.findings)


async def test_strict_spf_passes(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    records = {"target.test": ["v=spf1 include:_spf.example.com -all"]}
    with patch.object(email_security_module, "_query_txt", _txt_map(records)):
        output = await EmailSecurityScanner().run(ctx)

    assert not any(f.id in ("email-missing-spf", "email-spf-allows-all") for f in output.findings)
    assert any(c.label == "SPF record present" for c in output.passed_controls)


async def test_missing_dmarc_flagged(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    with patch.object(email_security_module, "_query_txt", _txt_map({})):
        output = await EmailSecurityScanner().run(ctx)

    assert any(f.id == "email-missing-dmarc" for f in output.findings)


async def test_dmarc_policy_none_flagged(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    records = {"_dmarc.target.test": ["v=DMARC1; p=none; rua=mailto:x@target.test"]}
    with patch.object(email_security_module, "_query_txt", _txt_map(records)):
        output = await EmailSecurityScanner().run(ctx)

    assert any(f.id == "email-dmarc-policy-none" for f in output.findings)


async def test_dmarc_policy_reject_passes(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    records = {"_dmarc.target.test": ["v=DMARC1; p=reject; rua=mailto:x@target.test"]}
    with patch.object(email_security_module, "_query_txt", _txt_map(records)):
        output = await EmailSecurityScanner().run(ctx)

    assert not any(f.id in ("email-missing-dmarc", "email-dmarc-policy-none") for f in output.findings)
    assert any(c.label == "DMARC enforced" for c in output.passed_controls)


async def test_dkim_common_selector_found(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    records = {"google._domainkey.target.test": ["v=DKIM1; k=rsa; p=MIGfMA0G..."]}
    with patch.object(email_security_module, "_query_txt", _txt_map(records)):
        output = await EmailSecurityScanner().run(ctx)

    assert any(c.label == "DKIM record found" for c in output.passed_controls)


async def test_dkim_not_confirmed_when_no_selector_resolves(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    with patch.object(email_security_module, "_query_txt", _txt_map({})):
        output = await EmailSecurityScanner().run(ctx)

    assert any(f.id == "email-dkim-not-confirmed" for f in output.findings)
