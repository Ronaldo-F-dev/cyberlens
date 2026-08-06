import respx
from httpx import Response

from cyberlens.scanners import subdomain_takeover as subdomain_takeover_module
from cyberlens.scanners.subdomain_takeover import SubdomainTakeoverScanner
from tests.conftest import make_ctx


def _only_www_resolves(cname: str):
    def _resolve(fqdn: str) -> str | None:
        return cname if fqdn == "www.target.test" else None

    return _resolve


@respx.mock
async def test_dangling_s3_bucket_confirmed(http_client, monkeypatch):
    monkeypatch.setattr(
        subdomain_takeover_module, "_resolve_cname", _only_www_resolves("mybucket.s3.amazonaws.com")
    )
    respx.get("https://www.target.test/").mock(
        return_value=Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await SubdomainTakeoverScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "subdomain-takeover-www.target.test")
    assert finding.cwe == "CWE-350"
    assert "NoSuchBucket" in finding.evidence


@respx.mock
async def test_matched_cname_but_claimed_resource_yields_passed_control(http_client, monkeypatch):
    monkeypatch.setattr(
        subdomain_takeover_module, "_resolve_cname", _only_www_resolves("mybucket.s3.amazonaws.com")
    )
    respx.get("https://www.target.test/").mock(return_value=Response(200, text="<html>real site</html>"))

    ctx = make_ctx("https://target.test/", http_client)
    output = await SubdomainTakeoverScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No subdomain takeover confirmed" for c in output.passed_controls)


async def test_no_dangling_cnames_yields_passed_control(http_client, monkeypatch):
    monkeypatch.setattr(subdomain_takeover_module, "_resolve_cname", lambda fqdn: None)

    ctx = make_ctx("https://target.test/", http_client)
    output = await SubdomainTakeoverScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No dangling third-party subdomains found" for c in output.passed_controls)
