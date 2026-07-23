from cyberlens.core.models import Finding, ScanResult, Severity


def _finding(id, severity):
    return Finding(id=id, title=id, severity=severity, description="d")


def test_actionable_findings_sorted_excludes_info():
    result = ScanResult(
        target="https://example.invalid",
        scan_date="2026-01-01",
        findings=[
            _finding("crit", Severity.CRITICAL),
            _finding("info1", Severity.INFO),
            _finding("low", Severity.LOW),
            _finding("info2", Severity.INFO),
        ],
    )

    actionable = result.actionable_findings_sorted

    assert [f.id for f in actionable] == ["crit", "low"]
    assert all(f.severity != Severity.INFO for f in actionable)


def test_actionable_findings_sorted_empty_when_only_info():
    result = ScanResult(
        target="https://example.invalid",
        scan_date="2026-01-01",
        findings=[_finding("info1", Severity.INFO)],
    )

    assert result.actionable_findings_sorted == []
