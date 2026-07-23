"""Tests for core/browsers.py.

`run_across_engines`'s actual browser launching is exercised manually
end-to-end (see storage.py/xss.py/clickjacking.py, which all depend on
it) — real Chromium/Firefox/WebKit aren't started here. Its per-engine
error-handling logic (a callback failure on one engine must not prevent
the others from being tried) *is* tested directly below, using a fake
`async_playwright()` so no real browser is needed. `merge_engine_outputs`
is pure and needs no mocking at all.
"""

import cyberlens.core.browsers as browsers_module
from cyberlens.core.browsers import merge_engine_outputs, run_across_engines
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


class _FakeBrowser:
    async def close(self):
        pass


class _FakeBrowserType:
    async def launch(self, headless=True):
        return _FakeBrowser()


class _FailingLaunchBrowserType:
    async def launch(self, headless=True):
        raise RuntimeError("not installed")


class _FakePlaywrightCM:
    def __init__(self, browser_types):
        for name, browser_type in browser_types.items():
            setattr(self, name, browser_type)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False


async def test_run_across_engines_continues_after_one_engine_callback_fails(monkeypatch):
    """Regression test: a real-world timeout on chromium (the first engine
    tried) must not prevent firefox/webkit from being attempted too — an
    earlier version let the exception propagate immediately, silently
    skipping every engine after the failing one."""
    monkeypatch.setattr(
        browsers_module,
        "async_playwright",
        lambda: _FakePlaywrightCM(
            {"chromium": _FakeBrowserType(), "firefox": _FakeBrowserType(), "webkit": _FakeBrowserType()}
        ),
    )

    async def callback(engine_name, browser):
        if engine_name == "chromium":
            raise TimeoutError("chromium timed out")
        return ScannerOutput(passed_controls=[PassedControl(label=f"ok-{engine_name}", detail="")])

    results = await run_across_engines(callback)

    assert "chromium" not in results
    assert "firefox" in results
    assert "webkit" in results


async def test_run_across_engines_skips_engines_that_fail_to_launch(monkeypatch):
    monkeypatch.setattr(
        browsers_module,
        "async_playwright",
        lambda: _FakePlaywrightCM(
            {"chromium": _FakeBrowserType(), "firefox": _FailingLaunchBrowserType(), "webkit": _FakeBrowserType()}
        ),
    )

    async def callback(engine_name, browser):
        return ScannerOutput(passed_controls=[PassedControl(label=f"ok-{engine_name}", detail="")])

    results = await run_across_engines(callback)

    assert set(results.keys()) == {"chromium", "webkit"}


async def test_run_across_engines_raises_when_every_engine_fails(monkeypatch):
    monkeypatch.setattr(
        browsers_module,
        "async_playwright",
        lambda: _FakePlaywrightCM(
            {"chromium": _FailingLaunchBrowserType(), "firefox": _FailingLaunchBrowserType(), "webkit": _FailingLaunchBrowserType()}
        ),
    )

    async def callback(engine_name, browser):
        return ScannerOutput()

    try:
        await run_across_engines(callback)
        assert False, "expected RuntimeError"
    except RuntimeError as exc:
        assert "No Playwright browser engine available" in str(exc)
