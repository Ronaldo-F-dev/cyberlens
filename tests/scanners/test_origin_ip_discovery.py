import socket

import httpx
import respx
from httpx import Response

from cyberlens.scanners.origin_ip_discovery import (
    OriginIPDiscoveryScanner,
    _build_candidate_hostnames,
    _looks_same_site,
)
from tests.conftest import make_ctx


async def test_no_waf_detected_skips_entirely(http_client, monkeypatch):
    calls = []
    monkeypatch.setattr(socket, "gethostbyname", lambda hostname: calls.append(hostname) or "203.0.113.10")

    ctx = make_ctx("https://target.test/", http_client)
    output = await OriginIPDiscoveryScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Origin-IP discovery not performed" for c in output.passed_controls)
    assert calls == []  # never even tries to resolve anything without a detected WAF


@respx.mock
async def test_origin_fetch_failure_skips(http_client, monkeypatch):
    monkeypatch.setattr(socket, "gethostbyname", lambda hostname: "203.0.113.10")
    respx.get("https://target.test/").mock(side_effect=httpx.ConnectError("boom"))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.tech_fingerprint["waf"] = "Cloudflare"
    output = await OriginIPDiscoveryScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Origin-IP discovery not performed" for c in output.passed_controls)


@respx.mock
async def test_directly_reachable_origin_flagged(http_client, monkeypatch):
    real_body = "<html><title>Real Site</title><body>Welcome</body></html>"
    respx.get("https://target.test/").mock(return_value=Response(200, text=real_body))

    def _resolve(hostname):
        if hostname == "target.test":
            return "198.51.100.1"  # the CDN's own IP
        if hostname == "mail.target.test":
            return "203.0.113.10"  # a different IP: the real origin
        raise OSError("not found")

    monkeypatch.setattr(socket, "gethostbyname", _resolve)

    async def _fetch(ip, port, scheme, host_header, path="/"):
        if ip == "203.0.113.10":
            return 200, real_body
        return 404, "not found"

    monkeypatch.setattr("cyberlens.scanners.origin_ip_discovery.fetch_with_host_override", _fetch)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.tech_fingerprint["waf"] = "Cloudflare"
    output = await OriginIPDiscoveryScanner().run(ctx)

    assert any(f.id == "origin-ip-exposed-203-0-113-10" for f in output.findings)
    finding = next(f for f in output.findings if f.id == "origin-ip-exposed-203-0-113-10")
    assert "mail.target.test" in finding.description


@respx.mock
async def test_same_cdn_ip_candidates_are_skipped(http_client, monkeypatch):
    real_body = "<html><title>Real Site</title></html>"
    respx.get("https://target.test/").mock(return_value=Response(200, text=real_body))

    monkeypatch.setattr(socket, "gethostbyname", lambda hostname: "198.51.100.1")

    called = []

    async def _fetch(ip, port, scheme, host_header, path="/"):
        called.append(ip)
        return 200, real_body

    monkeypatch.setattr("cyberlens.scanners.origin_ip_discovery.fetch_with_host_override", _fetch)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.tech_fingerprint["waf"] = "Cloudflare"
    output = await OriginIPDiscoveryScanner().run(ctx)

    assert not output.findings
    assert called == []  # every candidate resolved to the same (CDN) IP, so none were probed
    assert any(c.label == "No directly reachable origin server found" for c in output.passed_controls)


def test_build_candidate_hostnames_adds_bare_domain_for_www():
    candidates = _build_candidate_hostnames("www.target.test")
    assert "target.test" in candidates
    assert "mail.www.target.test" in candidates


def test_build_candidate_hostnames_adds_www_for_bare_domain():
    candidates = _build_candidate_hostnames("target.test")
    assert "www.target.test" in candidates


def test_looks_same_site_identical_bodies():
    assert _looks_same_site("same body", "same body")


def test_looks_same_site_matches_via_title_when_body_differs():
    candidate = "<html><title>My Site</title><body>csrf-token-abc</body></html>"
    real = "<html><title>My Site</title><body>csrf-token-xyz</body></html>"
    assert _looks_same_site(candidate, real)


def test_looks_same_site_rejects_unrelated_content():
    assert not _looks_same_site("<html><title>Mail Server</title></html>", "<html><title>Real Site</title></html>")
