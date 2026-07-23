"""Multi-engine Playwright helper: run a browser-based check across every
installed engine (Chromium/Firefox/WebKit) instead of only Chromium.

A protection that works in one browser engine but not another (e.g. a
clickjacking defense that only Chromium enforces) is a real, distinct
finding a single-engine scan would miss entirely. Used by storage.py,
xss.py, and clickjacking.py.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Awaitable, Callable

from playwright.async_api import async_playwright

from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import ScannerOutput

ENGINES = ("chromium", "firefox", "webkit")

EngineCallback = Callable[[str, object], Awaitable[ScannerOutput]]


async def run_across_engines(callback: EngineCallback) -> dict[str, ScannerOutput]:
    """Call `callback(engine_name, browser)` for every Playwright engine that
    launches successfully; engines that aren't installed are skipped.

    Raises RuntimeError if not a single engine could be launched, so the
    caller's exception propagates to the scan engine and is recorded as a
    non-fatal error — the same behavior as before this module existed, when
    a missing Chromium install meant the whole check was skipped.
    """
    results: dict[str, ScannerOutput] = {}
    launch_errors: list[str] = []

    async with async_playwright() as pw:
        for engine_name in ENGINES:
            browser_type = getattr(pw, engine_name)
            try:
                browser = await browser_type.launch(headless=True)
            except Exception as exc:
                launch_errors.append(f"{engine_name}: {exc}")
                continue
            try:
                results[engine_name] = await callback(engine_name, browser)
            finally:
                await browser.close()

    if not results:
        raise RuntimeError(f"No Playwright browser engine available ({'; '.join(launch_errors)})")

    return results


def merge_engine_outputs(per_engine: dict[str, ScannerOutput]) -> ScannerOutput:
    """Merge per-engine ScannerOutputs into one.

    A finding/control that appears under the same id/label on multiple
    engines is merged into a single entry noting which engines confirmed
    it. A finding that only fired on *some* of the tested engines is
    flagged as browser-inconsistent in its title/description — that
    inconsistency is itself security-relevant, not just deduplication
    noise.
    """
    tested_engines = sorted(per_engine.keys())

    findings_by_id: dict[str, list[tuple[str, Finding]]] = defaultdict(list)
    for engine, output in per_engine.items():
        for finding in output.findings:
            findings_by_id[finding.id].append((engine, finding))

    controls_by_label: dict[str, list[tuple[str, PassedControl]]] = defaultdict(list)
    for engine, output in per_engine.items():
        for control in output.passed_controls:
            controls_by_label[control.label].append((engine, control))

    merged = ScannerOutput()

    for entries in findings_by_id.values():
        confirmed_on = sorted(engine for engine, _ in entries)
        # Prefer an entry that carries a screenshot, so the merged finding
        # keeps visual evidence even if the first engine tried didn't capture one.
        _, base = max(entries, key=lambda pair: pair[1].screenshot_base64 is not None)
        base = base.model_copy()

        if set(confirmed_on) < set(tested_engines):
            missing = sorted(set(tested_engines) - set(confirmed_on))
            base.title = f"{base.title} (Inconsistent Across Browsers)"
            base.description += (
                f" Reproduced on: {', '.join(confirmed_on)}. NOT reproduced on: "
                f"{', '.join(missing)} — this inconsistency itself may be worth "
                "investigating (e.g. a protection enforced by only some browsers)."
            )
        else:
            base.description += f" Confirmed consistently across: {', '.join(confirmed_on)}."

        merged.findings.append(base)

    for entries in controls_by_label.values():
        confirmed_on = sorted(engine for engine, _ in entries)
        _, base = entries[0]
        base = base.model_copy()
        base.detail += f" (tested on: {', '.join(confirmed_on)})"
        merged.passed_controls.append(base)

    return merged
