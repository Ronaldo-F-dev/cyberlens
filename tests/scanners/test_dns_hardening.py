from cyberlens.scanners import dns_hardening as dns_hardening_module
from cyberlens.scanners.dns_hardening import DNSHardeningScanner
from tests.conftest import make_ctx


async def test_dnssec_absent_flagged(http_client, monkeypatch):
    monkeypatch.setattr(dns_hardening_module, "_check_dnssec", lambda hostname: False)
    monkeypatch.setattr(dns_hardening_module, "_attempt_zone_transfer", lambda hostname: None)
    monkeypatch.setattr(dns_hardening_module, "_enumerate_subdomains", lambda hostname: [])

    ctx = make_ctx("https://target.test/", http_client)
    output = await DNSHardeningScanner().run(ctx)

    assert any(f.id == "dns-dnssec-not-enabled" for f in output.findings)


async def test_dnssec_present_yields_passed_control(http_client, monkeypatch):
    monkeypatch.setattr(dns_hardening_module, "_check_dnssec", lambda hostname: True)
    monkeypatch.setattr(dns_hardening_module, "_attempt_zone_transfer", lambda hostname: None)
    monkeypatch.setattr(dns_hardening_module, "_enumerate_subdomains", lambda hostname: [])

    ctx = make_ctx("https://target.test/", http_client)
    output = await DNSHardeningScanner().run(ctx)

    assert not any(f.id == "dns-dnssec-not-enabled" for f in output.findings)
    assert any(c.label == "DNSSEC" for c in output.passed_controls)


async def test_zone_transfer_allowed_flagged(http_client, monkeypatch):
    monkeypatch.setattr(dns_hardening_module, "_check_dnssec", lambda hostname: True)
    monkeypatch.setattr(
        dns_hardening_module,
        "_attempt_zone_transfer",
        lambda hostname: ["internal.target.test", "vpn-gateway.target.test"],
    )
    monkeypatch.setattr(dns_hardening_module, "_enumerate_subdomains", lambda hostname: [])

    ctx = make_ctx("https://target.test/", http_client)
    output = await DNSHardeningScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "dns-zone-transfer-allowed")
    assert "internal.target.test" in finding.evidence


async def test_zone_transfer_refused_yields_passed_control(http_client, monkeypatch):
    monkeypatch.setattr(dns_hardening_module, "_check_dnssec", lambda hostname: True)
    monkeypatch.setattr(dns_hardening_module, "_attempt_zone_transfer", lambda hostname: None)
    monkeypatch.setattr(dns_hardening_module, "_enumerate_subdomains", lambda hostname: [])

    ctx = make_ctx("https://target.test/", http_client)
    output = await DNSHardeningScanner().run(ctx)

    assert not any(f.id == "dns-zone-transfer-allowed" for f in output.findings)
    assert any(c.label == "DNS zone transfer" for c in output.passed_controls)


async def test_subdomains_discovered_flagged(http_client, monkeypatch):
    monkeypatch.setattr(dns_hardening_module, "_check_dnssec", lambda hostname: True)
    monkeypatch.setattr(dns_hardening_module, "_attempt_zone_transfer", lambda hostname: None)
    monkeypatch.setattr(dns_hardening_module, "_enumerate_subdomains", lambda hostname: ["www", "mail"])

    ctx = make_ctx("https://target.test/", http_client)
    output = await DNSHardeningScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "dns-subdomains-discovered")
    assert "www.target.test" in finding.evidence
    assert "mail.target.test" in finding.evidence


async def test_no_subdomains_discovered_yields_no_finding(http_client, monkeypatch):
    monkeypatch.setattr(dns_hardening_module, "_check_dnssec", lambda hostname: True)
    monkeypatch.setattr(dns_hardening_module, "_attempt_zone_transfer", lambda hostname: None)
    monkeypatch.setattr(dns_hardening_module, "_enumerate_subdomains", lambda hostname: [])

    ctx = make_ctx("https://target.test/", http_client)
    output = await DNSHardeningScanner().run(ctx)

    assert not any(f.id == "dns-subdomains-discovered" for f in output.findings)
