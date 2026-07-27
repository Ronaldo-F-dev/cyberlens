import respx
from httpx import Response

from cyberlens.scanners import recon as recon_module
from cyberlens.scanners.recon import ReconScanner
from tests.conftest import make_ctx


def _fake_whois_summary(domain, registrar=None, owner=None):
    from cyberlens.core.whois_lookup import WhoisSummary

    return WhoisSummary(domain=domain, registrar=registrar, owner=owner, whois_server=None, raw="")


@respx.mock
async def test_recon_records_dns_and_banner(http_client, monkeypatch):
    monkeypatch.setattr(recon_module, "_resolve_dns", lambda hostname: {"A": ["93.184.216.34"]})
    monkeypatch.setattr(recon_module, "_resolve_ip", lambda hostname: "93.184.216.34")

    async def fake_lookup_domain(hostname):
        return _fake_whois_summary(hostname)

    monkeypatch.setattr(recon_module, "lookup_domain", fake_lookup_domain)
    respx.get("https://target.test/").mock(return_value=Response(200, headers={"server": "nginx"}))

    ctx = make_ctx("https://target.test/", http_client)
    output = await ReconScanner().run(ctx)

    assert ctx.tech_fingerprint["server_banner"] == "nginx"
    assert ctx.tech_fingerprint["ip"] == "93.184.216.34"
    assert any(c.label == "DNS resolution" for c in output.passed_controls)


@respx.mock
async def test_recon_handles_dns_failure_gracefully(http_client, monkeypatch):
    monkeypatch.setattr(recon_module, "_resolve_dns", lambda hostname: {})
    monkeypatch.setattr(recon_module, "_resolve_ip", lambda hostname: None)

    async def fake_lookup_domain(hostname):
        return _fake_whois_summary(hostname)

    monkeypatch.setattr(recon_module, "lookup_domain", fake_lookup_domain)
    respx.get("https://target.test/").mock(return_value=Response(200))

    ctx = make_ctx("https://target.test/", http_client)
    output = await ReconScanner().run(ctx)

    assert output.passed_controls == []
    assert "ip" not in ctx.tech_fingerprint


@respx.mock
async def test_recon_records_whois_registrar_and_owner(http_client, monkeypatch):
    monkeypatch.setattr(recon_module, "_resolve_dns", lambda hostname: {})
    monkeypatch.setattr(recon_module, "_resolve_ip", lambda hostname: None)

    async def fake_lookup_domain(hostname):
        return _fake_whois_summary(hostname, registrar="NameCheap, Inc.", owner="Acme Corp")

    monkeypatch.setattr(recon_module, "lookup_domain", fake_lookup_domain)
    respx.get("https://target.test/").mock(return_value=Response(200))

    ctx = make_ctx("https://target.test/", http_client)
    output = await ReconScanner().run(ctx)

    assert ctx.tech_fingerprint["whois_registrar"] == "NameCheap, Inc."
    assert ctx.tech_fingerprint["whois_owner"] == "Acme Corp"
    assert any(c.label == "WHOIS lookup" for c in output.passed_controls)


@respx.mock
async def test_recon_whois_with_no_registrar_or_owner_adds_nothing(http_client, monkeypatch):
    monkeypatch.setattr(recon_module, "_resolve_dns", lambda hostname: {})
    monkeypatch.setattr(recon_module, "_resolve_ip", lambda hostname: None)

    async def fake_lookup_domain(hostname):
        return _fake_whois_summary(hostname)

    monkeypatch.setattr(recon_module, "lookup_domain", fake_lookup_domain)
    respx.get("https://target.test/").mock(return_value=Response(200))

    ctx = make_ctx("https://target.test/", http_client)
    output = await ReconScanner().run(ctx)

    assert "whois_registrar" not in ctx.tech_fingerprint
    assert "whois_owner" not in ctx.tech_fingerprint
    assert not any(c.label == "WHOIS lookup" for c in output.passed_controls)


@respx.mock
async def test_recon_whois_failure_does_not_abort_scan(http_client, monkeypatch):
    monkeypatch.setattr(recon_module, "_resolve_dns", lambda hostname: {})
    monkeypatch.setattr(recon_module, "_resolve_ip", lambda hostname: None)

    async def failing_lookup_domain(hostname):
        raise RuntimeError("whois server unreachable")

    monkeypatch.setattr(recon_module, "lookup_domain", failing_lookup_domain)
    respx.get("https://target.test/").mock(return_value=Response(200, headers={"server": "nginx"}))

    ctx = make_ctx("https://target.test/", http_client)
    output = await ReconScanner().run(ctx)

    assert ctx.tech_fingerprint["server_banner"] == "nginx"
    assert "whois_registrar" not in ctx.tech_fingerprint
