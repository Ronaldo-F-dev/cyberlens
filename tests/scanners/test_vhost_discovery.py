import socket

from cyberlens.scanners.vhost_discovery import VhostDiscoveryScanner, _looks_like_distinct_vhost
from tests.conftest import make_ctx


async def test_unresolvable_hostname_skips_probing(http_client, monkeypatch):
    def _raise(hostname):
        raise OSError("no such host")

    monkeypatch.setattr(socket, "gethostbyname", _raise)

    ctx = make_ctx("https://target.test/", http_client)
    output = await VhostDiscoveryScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Hidden virtual host discovery not performed" for c in output.passed_controls)


async def test_baseline_connection_failure_skips_probing(http_client, monkeypatch):
    monkeypatch.setattr(socket, "gethostbyname", lambda hostname: "203.0.113.10")

    async def _fetch(ip, port, scheme, host_header, path="/"):
        return None, ""

    monkeypatch.setattr("cyberlens.scanners.vhost_discovery.fetch_with_host_override", _fetch)

    ctx = make_ctx("https://target.test/", http_client)
    output = await VhostDiscoveryScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Hidden virtual host discovery not performed" for c in output.passed_controls)


async def test_distinct_vhost_flagged(http_client, monkeypatch):
    monkeypatch.setattr(socket, "gethostbyname", lambda hostname: "203.0.113.10")

    async def _fetch(ip, port, scheme, host_header, path="/"):
        if host_header.startswith("dev."):
            return 200, "<html><title>Internal Dashboard</title><body>Staging env</body></html>"
        return 404, "<html>not found</html>"

    monkeypatch.setattr("cyberlens.scanners.vhost_discovery.fetch_with_host_override", _fetch)

    ctx = make_ctx("https://target.test/", http_client)
    output = await VhostDiscoveryScanner().run(ctx)

    assert any(f.id == "vhost-discovery-dev-target-test" for f in output.findings)
    finding = next(f for f in output.findings if f.id == "vhost-discovery-dev-target-test")
    assert "dev.target.test" in finding.evidence
    assert not any(c.label == "No hidden virtual host discovered" for c in output.passed_controls)


async def test_no_distinct_vhost_passes(http_client, monkeypatch):
    monkeypatch.setattr(socket, "gethostbyname", lambda hostname: "203.0.113.10")

    async def _fetch(ip, port, scheme, host_header, path="/"):
        return 404, "<html>not found</html>"

    monkeypatch.setattr("cyberlens.scanners.vhost_discovery.fetch_with_host_override", _fetch)

    ctx = make_ctx("https://target.test/", http_client)
    output = await VhostDiscoveryScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No hidden virtual host discovered" for c in output.passed_controls)


def test_looks_like_distinct_vhost_requires_200():
    assert not _looks_like_distinct_vhost(404, "x" * 100, "bogus")


def test_looks_like_distinct_vhost_rejects_too_short_body():
    assert not _looks_like_distinct_vhost(200, "short", "bogus")


def test_looks_like_distinct_vhost_rejects_identical_to_bogus_baseline():
    body = "x" * 100
    assert not _looks_like_distinct_vhost(200, body, body)


def test_looks_like_distinct_vhost_rejects_gate_markers():
    body = "Please log in to continue. " * 5
    assert not _looks_like_distinct_vhost(200, body, "bogus")


def test_looks_like_distinct_vhost_accepts_real_content():
    body = "<html><title>Internal Tools</title><body>Welcome to the staging dashboard</body></html>"
    assert _looks_like_distinct_vhost(200, body, "<html>not found</html>")
