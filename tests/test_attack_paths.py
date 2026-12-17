from cyberlens.core.attack_paths import correlate_findings
from cyberlens.core.models import Finding, Severity


def _finding(id_: str, title: str = "") -> Finding:
    return Finding(id=id_, title=title or id_, severity=Severity.HIGH, description="d")


def test_single_admin_access_finding_does_not_correlate():
    findings = [_finding("bfla-confirmed-admin-panel")]

    paths = correlate_findings(findings)

    assert paths == []


def test_two_admin_access_findings_correlate():
    findings = [
        _finding("bfla-confirmed-admin-panel", "BFLA"),
        _finding("sqli-auth-bypass-confirmed-login", "SQLi auth bypass"),
    ]

    paths = correlate_findings(findings)

    assert len(paths) == 1
    assert paths[0].title == "Multiple independent paths to administrative access"
    assert paths[0].severity == Severity.CRITICAL
    assert set(paths[0].finding_ids) == {
        "bfla-confirmed-admin-panel",
        "sqli-auth-bypass-confirmed-login",
    }


def test_xss_and_missing_httponly_correlate():
    findings = [
        _finding("xss-reflected-search"),
        _finding("storage-cookie-readable-via-js"),
    ]

    paths = correlate_findings(findings)

    assert len(paths) == 1
    assert "session cookie" in paths[0].title.lower()
    assert set(paths[0].finding_ids) == {"xss-reflected-search", "storage-cookie-readable-via-js"}


def test_xss_without_missing_httponly_does_not_correlate():
    findings = [_finding("xss-reflected-search")]

    paths = correlate_findings(findings)

    assert paths == []


def test_ssrf_cloud_metadata_and_leaked_secret_correlate():
    findings = [
        _finding("ssrf-cloud-metadata-abc123"),
        _finding("secrets-leak-aws-access-key"),
    ]

    paths = correlate_findings(findings)

    assert len(paths) == 1
    assert "Cloud credentials exposed" in paths[0].title
    assert set(paths[0].finding_ids) == {"ssrf-cloud-metadata-abc123", "secrets-leak-aws-access-key"}


def test_ssrf_cloud_metadata_without_leaked_secret_does_not_correlate():
    findings = [_finding("ssrf-cloud-metadata-abc123")]

    paths = correlate_findings(findings)

    assert paths == []


def test_unrelated_findings_produce_no_attack_paths():
    findings = [_finding("headers-missing-csp"), _finding("tls-weak-cipher")]

    paths = correlate_findings(findings)

    assert paths == []


def test_origin_ip_exposed_and_waf_targeted_finding_correlate():
    findings = [
        _finding("origin-ip-exposed-203-0-113-10", "Origin IP Exposed"),
        _finding("sqli-union-based-abc123", "SQLi (union-based)"),
    ]

    paths = correlate_findings(findings)

    assert len(paths) == 1
    assert "WAF/CDN protection is bypassable" in paths[0].title
    assert paths[0].severity == Severity.CRITICAL
    assert set(paths[0].finding_ids) == {"origin-ip-exposed-203-0-113-10", "sqli-union-based-abc123"}


def test_origin_ip_exposed_and_sensitive_path_discovery_correlate():
    findings = [
        _finding("origin-ip-exposed-203-0-113-10"),
        _finding("discovery-exposed-actuator-heapdump"),
    ]

    paths = correlate_findings(findings)

    assert len(paths) == 1
    assert "WAF/CDN protection is bypassable" in paths[0].title


def test_origin_ip_exposed_without_waf_targeted_finding_does_not_correlate():
    findings = [_finding("origin-ip-exposed-203-0-113-10")]

    paths = correlate_findings(findings)

    assert paths == []


def test_origin_ip_exposed_and_vhost_discovery_correlate():
    findings = [
        _finding("origin-ip-exposed-203-0-113-10"),
        _finding("vhost-discovery-staging-example-com"),
    ]

    paths = correlate_findings(findings)

    assert len(paths) == 1
    assert paths[0].title == "Hidden environments are reachable directly at the origin"
    assert paths[0].severity == Severity.HIGH
    assert set(paths[0].finding_ids) == {
        "origin-ip-exposed-203-0-113-10",
        "vhost-discovery-staging-example-com",
    }


def test_vhost_discovery_without_origin_ip_exposed_does_not_correlate():
    findings = [_finding("vhost-discovery-staging-example-com")]

    paths = correlate_findings(findings)

    assert paths == []
