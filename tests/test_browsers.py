"""Tests for the cross-engine merge logic in core/browsers.py.

`run_across_engines` itself launches real Playwright browsers and is
exercised manually end-to-end (see storage.py/xss.py/clickjacking.py,
which all depend on it) rather than here — these tests cover
`merge_engine_outputs`, which is pure and doesn't need a browser.
"""

from cyberlens.core.browsers import merge_engine_outputs
from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.scanners.base import ScannerOutput


def _finding(id="f1", **overrides):
    defaults = dict(id=id, title="Some Finding", severity=Severity.HIGH, description="desc")
    defaults.update(overrides)
    return Finding(**defaults)


def test_finding_confirmed_on_all_engines_merged_into_one():
    per_engine = {
        "chromium": ScannerOutput(findings=[_finding()]),
        "firefox": ScannerOutput(findings=[_finding()]),
        "webkit": ScannerOutput(findings=[_finding()]),
    }

    merged = merge_engine_outputs(per_engine)

    assert len(merged.findings) == 1
    assert "Inconsistent Across Browsers" not in merged.findings[0].title
    assert "Confirmed consistently across: chromium, firefox, webkit" in merged.findings[0].description


def test_finding_on_some_engines_flagged_as_inconsistent():
    per_engine = {
        "chromium": ScannerOutput(findings=[]),
        "firefox": ScannerOutput(findings=[_finding()]),
        "webkit": ScannerOutput(findings=[]),
    }

    merged = merge_engine_outputs(per_engine)

    assert len(merged.findings) == 1
    assert "Inconsistent Across Browsers" in merged.findings[0].title
    assert "Reproduced on: firefox" in merged.findings[0].description
    assert "NOT reproduced on: chromium, webkit" in merged.findings[0].description


def test_merge_prefers_finding_with_screenshot():
    per_engine = {
        "chromium": ScannerOutput(findings=[_finding(screenshot_base64=None)]),
        "firefox": ScannerOutput(findings=[_finding(screenshot_base64="ZmFrZQ==")]),
    }

    merged = merge_engine_outputs(per_engine)

    assert merged.findings[0].screenshot_base64 == "ZmFrZQ=="


def test_passed_controls_merged_with_tested_engines_noted():
    per_engine = {
        "chromium": ScannerOutput(
            passed_controls=[PassedControl(label="No mixed content", detail="all HTTPS")]
        ),
        "firefox": ScannerOutput(
            passed_controls=[PassedControl(label="No mixed content", detail="all HTTPS")]
        ),
    }

    merged = merge_engine_outputs(per_engine)

    assert len(merged.passed_controls) == 1
    assert "tested on: chromium, firefox" in merged.passed_controls[0].detail


def test_empty_input_yields_empty_output():
    merged = merge_engine_outputs({})
    assert merged.findings == []
    assert merged.passed_controls == []
