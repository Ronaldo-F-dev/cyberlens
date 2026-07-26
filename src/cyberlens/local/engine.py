"""Local scan engine: walks a project directory once and runs the selected
local scanner modules against the resulting file list."""

from __future__ import annotations

import asyncio
import datetime
from pathlib import Path
from typing import Callable

import httpx

from cyberlens.core.models import ScanResult
from cyberlens.local.base import IGNORED_DIR_NAMES, LocalBaseScanner, LocalScanContext
from cyberlens.local.scanners.dangerous_js import DangerousJSScanner
from cyberlens.local.scanners.dependencies import DependencyScanner
from cyberlens.local.scanners.env_exposure import EnvExposureScanner
from cyberlens.local.scanners.secrets import LocalSecretsScanner
from cyberlens.local.scanners.sri import LocalSRIScanner

ALL_LOCAL_SCANNERS: dict[str, type[LocalBaseScanner]] = {
    "local_secrets": LocalSecretsScanner,
    "env_exposure": EnvExposureScanner,
    "dangerous_js": DangerousJSScanner,
    "local_sri": LocalSRIScanner,
    "dependencies": DependencyScanner,
}


ProgressCallback = Callable[[str, str], None]


async def run_local_scan(
    path: str,
    modules: list[str] | None = None,
    timeout: float = 10.0,
    on_progress: ProgressCallback | None = None,
) -> ScanResult:
    """Run the selected local scanner modules against the project at `path`.

    Unlike the web engine, there is no authorization gate here: scanning
    your own local files carries none of the risk of sending traffic to a
    target you may not own.

    `on_progress`, if given, is called as `on_progress(event, name)` — event
    is "start"/"done"/"error", name a scanner's registered name or "walk"
    for the initial directory walk — so the CLI can render live progress.
    See core/engine.py's run_scan for the same convention.
    """
    selected = modules or list(ALL_LOCAL_SCANNERS.keys())
    unknown = set(selected) - set(ALL_LOCAL_SCANNERS.keys())
    if unknown:
        raise ValueError(f"Unknown local scanner module(s): {', '.join(sorted(unknown))}")

    root = Path(path).resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {root}")

    result = ScanResult(target=str(root), scan_date=datetime.date.today().isoformat())

    _notify(on_progress, "start", "walk")
    async with httpx.AsyncClient(timeout=timeout) as client:
        ctx = LocalScanContext(root=root, files=_walk(root), client=client)
        _notify(on_progress, "done", "walk")

        outputs = await asyncio.gather(
            *[_run_one(name, ctx, on_progress) for name in selected],
            return_exceptions=True,
        )
        for name, output in zip(selected, outputs):
            if isinstance(output, Exception):
                result.errors.append(f"{name}: {output!r}")
                continue
            for finding in output.findings:
                finding.scanner = name
            for control in output.passed_controls:
                control.scanner = name
            result.findings.extend(output.findings)
            result.passed_controls.extend(output.passed_controls)

    result.tech_fingerprint["files_scanned"] = str(len(ctx.files))
    return result


def _notify(on_progress: ProgressCallback | None, event: str, name: str) -> None:
    if on_progress is not None:
        try:
            on_progress(event, name)
        except Exception:
            pass  # a broken progress renderer must never abort the scan itself


async def _run_one(name: str, ctx: LocalScanContext, on_progress: ProgressCallback | None = None):
    _notify(on_progress, "start", name)
    scanner = ALL_LOCAL_SCANNERS[name]()
    try:
        output = await scanner.run(ctx)
    except Exception:
        _notify(on_progress, "error", name)
        raise
    _notify(on_progress, "done", name)
    return output


def _walk(root: Path) -> list[Path]:
    files: list[Path] = []
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_dir():
                if entry.name not in IGNORED_DIR_NAMES:
                    stack.append(entry)
            elif entry.is_file():
                files.append(entry)
    return files
