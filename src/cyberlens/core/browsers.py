"""Multi-engine Playwright helper: run a browser-based check across every
installed engine (Chromium/Firefox/WebKit) instead of only Chromium.

A protection that works in one browser engine but not another (e.g. a
clickjacking defense that only Chromium enforces) is a real, distinct
finding a single-engine scan would miss entirely. Used by storage.py,
xss.py, and clickjacking.py.
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Awaitable, Callable

from playwright.async_api import async_playwright

from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import ScanContext, ScannerOutput

ENGINES = ("chromium", "firefox", "webkit")

EngineCallback = Callable[[str, object], Awaitable[ScannerOutput]]


async def apply_session(context, ctx: ScanContext) -> None:
    """Apply the session captured by core/auth.py after a successful login
    to a freshly-created browser context, so it inherits the logged-in
    session instead of starting logged out. A no-op when no login happened
    (both auth_cookies/auth_local_storage empty) — every browser-context-
    creating scanner calls this right after `browser.new_context(...)` so
    authenticated scans "just work" without each one re-implementing login.

    Cookies are restored directly (`context.add_cookies`). localStorage is
    per-browser-context and starts empty in a fresh one — cookies alone do
    nothing for a site that authenticates via a bearer token kept in
    localStorage instead, so an init script that runs before any page
    script on every navigation in this context replays it too.
    """
    if ctx.auth_cookies:
        await context.add_cookies(ctx.auth_cookies)

    if ctx.auth_local_storage:
        # A plain top-level script (not a function expression) — add_init_script
        # injects this verbatim as a <script>, executed immediately on every
        # navigation in this context; wrapping it in `() => {...}` would only
        # define an unused arrow function instead of actually running anything.
        assignments = "\n".join(
            f"window.localStorage.setItem({json.dumps(key)}, {json.dumps(value)});"
            for key, value in ctx.auth_local_storage.items()
        )
        await context.add_init_script(assignments)


async def run_across_engines(callback: EngineCallback) -> dict[str, ScannerOutput]:
    """Call `callback(engine_name, browser)` for every Playwright engine that
    launches successfully; engines that aren't installed are skipped.

    A failure *during* one engine's callback (a navigation timeout, most
    commonly — real targets under concurrent load from the rest of a `--full`
    scan can be slow) is caught and recorded the same way a launch failure
    is, rather than aborting the whole function: chromium timing out must
    not prevent firefox/webkit from still being tried. Earlier versions of
    this function let such an exception propagate immediately, silently
    skipping every engine after the one that failed — on a system with all
    three installed, a single slow chromium response meant firefox/webkit
    were never even attempted, when either might have succeeded fine.

    Raises RuntimeError only if not a single engine produced a result at
    all, so the caller's exception propagates to the scan engine and is
    recorded as a non-fatal error — the same behavior as before this module
    existed, when a missing Chromium install meant the whole check was
    skipped.
    """
    results: dict[str, ScannerOutput] = {}
    errors: list[str] = []

    async with async_playwright() as pw:
        for engine_name in ENGINES:
            browser_type = getattr(pw, engine_name)
            try:
                browser = await browser_type.launch(headless=True)
            except Exception as exc:
                errors.append(f"{engine_name}: {exc}")
                continue
            try:
                results[engine_name] = await callback(engine_name, browser)
            except Exception as exc:
                errors.append(f"{engine_name}: {exc}")
            finally:
                await browser.close()

    if not results:
        raise RuntimeError(f"No Playwright browser engine available ({'; '.join(errors)})")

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
