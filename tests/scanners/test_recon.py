import respx
from httpx import Response

from cyberlens.scanners import recon as recon_module
from cyberlens.scanners.recon import ReconScanner
from tests.conftest import make_ctx


@respx.mock
async def test_recon_records_dns_and_banner(http_client, monkeypatch):
    monkeypatch.setattr(recon_module, "_resolve_dns", lambda hostname: {"A": ["93.184.216.34"]})
    monkeypatch.setattr(recon_module, "_resolve_ip", lambda hostname: "93.184.216.34")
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
    respx.get("https://target.test/").mock(return_value=Response(200))

    ctx = make_ctx("https://target.test/", http_client)
    output = await ReconScanner().run(ctx)

    assert output.passed_controls == []
    assert "ip" not in ctx.tech_fingerprint
