"""Base scanner interface for local (filesystem) project scans.

Mirrors `cyberlens.scanners.base` but the shared context is a filesystem
walk instead of an HTTP client — a scanner here reads project files, it
never sends network traffic except `dependencies.py`, which queries the
public OSV.dev advisory database over HTTPS (via `ctx.client`, so tests can
mock it with respx exactly like the web scanners).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from cyberlens.core.models import Finding, PassedControl

# Directories that are never useful to walk into: VCS internals, dependency
# trees (which can be huge and aren't the project's own source), build
# output, and virtualenvs.
IGNORED_DIR_NAMES = frozenset(
    {
        ".git", "node_modules", ".venv", "venv", "env", "dist", "build",
        "__pycache__", ".next", ".nuxt", "target", "vendor", ".tox",
        ".mypy_cache", ".pytest_cache", ".idea", ".vscode",
    }
)

# Files larger than this are skipped when reading content (avoids loading
# multi-gigabyte binaries/data files into memory for a text-pattern scan).
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024


@dataclass
class LocalScanContext:
    root: Path
    files: list[Path] = field(default_factory=list)
    client: httpx.AsyncClient | None = None


@dataclass
class LocalScannerOutput:
    findings: list[Finding] = field(default_factory=list)
    passed_controls: list[PassedControl] = field(default_factory=list)


class LocalBaseScanner(ABC):
    """A single local-project security check module."""

    name: str = "base"

    @abstractmethod
    async def run(self, ctx: LocalScanContext) -> LocalScannerOutput: ...


def iter_text_files(ctx: LocalScanContext, suffixes: tuple[str, ...] | None = None):
    """Yield (path, text) for each file in `ctx.files` that is small enough
    and decodes as UTF-8 text, optionally filtered to a set of suffixes."""
    for path in ctx.files:
        if suffixes is not None and path.suffix.lower() not in suffixes:
            continue
        try:
            if path.stat().st_size > MAX_FILE_SIZE_BYTES:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        yield path, text
