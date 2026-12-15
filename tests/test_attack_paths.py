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


def test_unrelated_findings_produce_no_attack_paths():
    findings = [_finding("headers-missing-csp"), _finding("tls-weak-cipher")]

    paths = correlate_findings(findings)

    assert paths == []
