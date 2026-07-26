"""CyberLens command-line entrypoint."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pyfiglet
import typer
from rich.console import Console

if sys.platform == "win32":
    # A legacy (non-UTF-8) Windows console codepage can't encode the
    # box-drawing characters in the ASCII-art banner or the em dash in
    # --help text - instead of just rendering them oddly, that raises
    # UnicodeEncodeError and crashes the whole command. Force UTF-8 so
    # worst case output looks slightly off instead of crashing outright.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    del _stream
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from cyberlens import __version__
from cyberlens.core.ai_summary import generate_executive_summary, translate_findings
from cyberlens.core.engine import ALL_SCANNERS, run_scan
from cyberlens.core.i18n import DEFAULT_LANGUAGE, SUPPORTED_LANGUAGES
from cyberlens.core.models import ScanResult
from cyberlens.local.engine import ALL_LOCAL_SCANNERS, run_local_scan
from cyberlens.reporting.generator import generate_report

app = typer.Typer(
    add_completion=False,
    help="CyberLens — automated web/API security scanner.",
)
console = Console()

# Pseudo-steps engines report through on_progress alongside real scanner names —
# shown in the live progress display but excluded from the overall module count/bar.
_PSEUDO_STEPS = {"preflight", "auth", "walk"}
_STEP_LABELS = {
    "preflight": "Preflight checks",
    "auth": "Authenticating",
    "walk": "Walking project files",
}


def _make_progress_reporter(progress: Progress, overall_task_id):
    """Build an on_progress callback that renders each in-flight scanner as its
    own spinner row, and advances the overall bar once per finished real module.

    Called synchronously from within the scan's own event loop (never from a
    separate thread), so mutating `progress`/this closure's dict here is safe.
    """
    task_ids: dict[str, int] = {}

    def on_progress(event: str, name: str) -> None:
        if event == "start":
            task_ids[name] = progress.add_task(_STEP_LABELS.get(name, name), total=None)
            return
        task_id = task_ids.pop(name, None)
        if task_id is not None:
            progress.remove_task(task_id)
        if name not in _PSEUDO_STEPS:
            progress.advance(overall_task_id)

    return on_progress


def _print_banner() -> None:
    banner = pyfiglet.figlet_format("CYBERLENS", font="ansi_shadow")
    console.print(f"[bold red]{banner}[/bold red]", highlight=False)
    console.print(f"[dim]v{__version__} — Application Security & Attack Surface Scanner[/dim]\n")


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    """CyberLens — automated web/API security scanner."""
    _print_banner()
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())
        raise typer.Exit()


@app.command("install-browsers")
def install_browsers(
    engines: str = typer.Option(
        "chromium",
        "--engines",
        help="Comma-separated Playwright engines to install: chromium, firefox, webkit.",
    ),
) -> None:
    """Download the Playwright browser engine(s) used by storage/clickjacking/xss/crawler.

    Not required for the rest of CyberLens (headers/tls/discovery/injection scanners, and
    scan-local, all work without it) — only the browser-driven checks need it. Safe to
    run again later to add another engine.
    """
    engine_list = [e.strip() for e in engines.split(",") if e.strip()]
    unknown = set(engine_list) - {"chromium", "firefox", "webkit"}
    if unknown:
        console.print(f"[red]Unknown engine(s): {', '.join(sorted(unknown))}[/red]")
        raise typer.Exit(code=1)

    console.print(f"[bold green]Downloading Playwright engine(s): {', '.join(engine_list)}...[/bold green]")

    import sys

    from playwright.__main__ import main as playwright_main

    original_argv = sys.argv
    try:
        sys.argv = ["playwright", "install"] + engine_list
        try:
            playwright_main()
        except SystemExit as exc:
            if exc.code not in (0, None):
                console.print(f"[red]Browser download failed (exit code {exc.code}).[/red]")
                raise typer.Exit(code=1)
    finally:
        sys.argv = original_argv

    console.print("[bold green]Done.[/bold green]")


@app.command("inspect")
def inspect_page(
    url: str = typer.Argument(..., help="URL to render and inspect."),
    output_dir: Path = typer.Option(
        Path("."), "--output-dir", "-o", help="Directory to write the rendered HTML/screenshot to."
    ),
) -> None:
    """Render URL in headless Chromium exactly like the crawler does, and save the
    resulting HTML + a full-page screenshot — a debugging aid for "why didn't CyberLens
    find any forms/links on this page". Two common causes this can help confirm:

    \b
    - Shadow DOM: if inputs live inside a shadow root, they're invisible to the crawler's
      HTML parsing (and to this command's automated check, for a *closed* shadow root —
      those can only be confirmed manually, via Chrome DevTools > Elements > right-click
      the field > Inspect, and looking for a "#shadow-root" node above it).
    - Bot detection: some sites serve different content to an automated/headless browser
      (checking navigator.webdriver, timing, etc.) than to a human's normal browser —
      compare this command's screenshot against what you see in your own browser.
    """
    asyncio.run(_inspect_page(url, output_dir))


async def _inspect_page(url: str, output_dir: Path) -> None:
    from playwright.async_api import async_playwright

    output_dir.mkdir(parents=True, exist_ok=True)

    console.print(f"[bold green]Rendering {url}...[/bold green]")

    async with async_playwright() as pw:
        try:
            browser = await pw.chromium.launch(headless=True)
        except Exception as exc:
            console.print(f"[red]Could not launch a Playwright browser: {exc}[/red]")
            raise typer.Exit(code=1)

        try:
            context = await browser.new_context(ignore_https_errors=True)
            page = await context.new_page()
            try:
                response = await page.goto(url, timeout=15_000, wait_until="load")
            except Exception as exc:
                console.print(f"[red]Navigation failed: {exc}[/red]")
                raise typer.Exit(code=1)

            try:
                await page.wait_for_load_state("networkidle", timeout=5_000)
            except Exception:
                pass
            await page.wait_for_timeout(1_500)

            html = await page.content()
            html_path = output_dir / "inspect.html"
            html_path.write_text(html, encoding="utf-8")

            screenshot_path = output_dir / "inspect.png"
            await page.screenshot(path=str(screenshot_path), full_page=True)

            input_count = await page.locator("input, textarea, select").count()
            form_count = await page.locator("form").count()
            open_shadow_hosts = await page.evaluate(
                "() => [...document.querySelectorAll('*')].filter(el => el.shadowRoot).length"
            )

            console.print(f"HTTP status: {response.status if response else 'N/A'}")
            console.print(f"<input>/<textarea>/<select> found in rendered DOM: {input_count}")
            console.print(f"<form> tags found: {form_count}")
            console.print(f"Elements with an open shadow root: {open_shadow_hosts}")
            if open_shadow_hosts > 0:
                console.print(
                    "[yellow]This page uses Shadow DOM[/yellow] — content inside a shadow "
                    "root is invisible to CyberLens's HTML-based form/link detection."
                )
            console.print(f"\nRendered HTML saved to: {html_path}")
            console.print(f"Screenshot saved to: {screenshot_path}")
        finally:
            await browser.close()


_DISCLAIMER = (
    "[bold red]CyberLens is a security scanning tool.[/bold red] Only scan targets you own or "
    "have explicit, documented authorization to test. Unauthorized scanning of third-party "
    "systems may be illegal in your jurisdiction."
)

_ACTIVE_FORMS_DISCLAIMER = (
    "[bold red]--active-forms enabled:[/bold red] CyberLens will submit real HTTP POST "
    "requests to every form discovered by the crawler, to test for SQL injection. This can "
    "trigger real side effects on the target (records created/modified, emails sent, etc.) "
    "if any of those forms perform a state-changing action."
)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target base URL, e.g. https://example.com"),
    output: Path = typer.Option(Path("report.pdf"), "--output", "-o", help="Report output path."),
    format: str = typer.Option("pdf", "--format", "-f", help="Report format: pdf, html, or json."),
    modules: str = typer.Option(
        None,
        "--modules",
        "-m",
        help=f"Comma-separated scanner modules to run (default: all). Available: {', '.join(ALL_SCANNERS)}",
    ),
    full: bool = typer.Option(
        False,
        "--full",
        help="Run every scanner module with active POST-form testing enabled — "
        "equivalent to omitting --modules and passing --active-forms. The active-forms "
        "disclaimer/confirmation still applies (use --confirm-active-forms to skip it "
        "non-interactively). Cannot be combined with --modules.",
    ),
    timeout: float = typer.Option(10.0, "--timeout", help="Per-request timeout in seconds."),
    confirm_authorized: bool = typer.Option(
        False,
        "--confirm-authorized",
        help="Confirm you are authorized to scan this target (skips the interactive prompt).",
    ),
    active_forms: bool = typer.Option(
        False,
        "--active-forms",
        help="Actively submit discovered POST forms to test for SQL injection. Sends real "
        "POST requests — see the printed disclaimer before enabling.",
    ),
    confirm_active_forms: bool = typer.Option(
        False,
        "--confirm-active-forms",
        help="Confirm real POST submissions for --active-forms (skips the interactive prompt).",
    ),
    ai_summary: bool = typer.Option(
        True,
        "--ai-summary/--no-ai-summary",
        help="Generate the executive summary with an LLM (sends target/finding titles to a "
        "third-party API — see README). Falls back to the static summary if unavailable.",
    ),
    language: str = typer.Option(
        DEFAULT_LANGUAGE,
        "--language",
        "-l",
        help=f"Report language for PDF/HTML output. Available: {', '.join(SUPPORTED_LANGUAGES)}.",
    ),
    auth_username: str = typer.Option(
        None,
        "--auth-username",
        help="Log in as this user (a real account you control on the target) right after "
        "the crawl, so the rest of the scan sees an authenticated view instead of an "
        "anonymous one. Password is read from the CYBERLENS_AUTH_PASSWORD environment "
        "variable, or prompted for interactively (hidden input) if that's not set — "
        "never pass it as a CLI argument, it would end up in shell history.",
    ),
) -> None:
    """Scan TARGET and write a security report to OUTPUT."""
    if full and modules:
        console.print(
            "[red]--full already runs every module; drop --modules or remove --full.[/red]"
        )
        raise typer.Exit(code=1)
    if full:
        active_forms = True

    console.print(_DISCLAIMER)

    if not confirm_authorized:
        authorized = typer.confirm(
            "Do you own this target or have explicit written authorization to test it?"
        )
        if not authorized:
            console.print("[red]Aborting: authorization not confirmed.[/red]")
            raise typer.Exit(code=1)

    if active_forms:
        console.print(_ACTIVE_FORMS_DISCLAIMER)
        if not confirm_active_forms:
            proceed = typer.confirm("Submit real POST requests to discovered forms?")
            if not proceed:
                console.print("[red]Aborting: active form testing not confirmed.[/red]")
                raise typer.Exit(code=1)

    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"

    selected_modules = [m.strip() for m in modules.split(",")] if modules else None
    if selected_modules:
        unknown = set(selected_modules) - set(ALL_SCANNERS)
        if unknown:
            console.print(f"[red]Unknown module(s): {', '.join(sorted(unknown))}[/red]")
            raise typer.Exit(code=1)

    if format not in ("pdf", "html", "json"):
        console.print(f"[red]Unknown format: {format!r}. Use pdf, html, or json.[/red]")
        raise typer.Exit(code=1)

    if language not in SUPPORTED_LANGUAGES:
        console.print(
            f"[red]Unknown language: {language!r}. Available: {', '.join(SUPPORTED_LANGUAGES)}.[/red]"
        )
        raise typer.Exit(code=1)

    auth_password = None
    if auth_username:
        auth_password = os.environ.get("CYBERLENS_AUTH_PASSWORD")
        if not auth_password:
            auth_password = typer.prompt(f"Password for {auth_username}", hide_input=True)

    total_modules = len(selected_modules) if selected_modules else len(ALL_SCANNERS)
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        overall_task_id = progress.add_task(f"Scanning {target}", total=total_modules)
        on_progress = _make_progress_reporter(progress, overall_task_id)
        result = asyncio.run(
            _scan_and_summarize(
                target,
                selected_modules,
                timeout,
                active_forms,
                ai_summary,
                language,
                auth_username,
                auth_password,
                on_progress,
            )
        )

    _print_summary(result)

    for error in result.errors:
        console.print(f"[yellow]Warning:[/yellow] {error}")

    report_path = generate_report(result, output, format, language=language)
    console.print(f"\n[bold green]Report written to {report_path}[/bold green]")


@app.command("scan-local")
def scan_local(
    path: Path = typer.Argument(..., help="Path to the local project directory to scan."),
    output: Path = typer.Option(Path("report.pdf"), "--output", "-o", help="Report output path."),
    format: str = typer.Option("pdf", "--format", "-f", help="Report format: pdf, html, or json."),
    modules: str = typer.Option(
        None,
        "--modules",
        "-m",
        help="Comma-separated local scanner modules to run (default: all). Available: "
        f"{', '.join(ALL_LOCAL_SCANNERS)}",
    ),
    timeout: float = typer.Option(
        10.0, "--timeout", help="Timeout in seconds for the OSV.dev dependency lookup."
    ),
    ai_summary: bool = typer.Option(
        True,
        "--ai-summary/--no-ai-summary",
        help="Generate the executive summary with an LLM (sends finding titles to a "
        "third-party API — see README). Falls back to the static summary if unavailable.",
    ),
    language: str = typer.Option(
        DEFAULT_LANGUAGE,
        "--language",
        "-l",
        help=f"Report language for PDF/HTML output. Available: {', '.join(SUPPORTED_LANGUAGES)}.",
    ),
) -> None:
    """Scan a local project directory (source code, not a live URL) and write a report.

    Unlike `scan`, this never sends traffic to the project itself — it only reads files
    on disk. The one exception is the `dependencies` module, which queries the public
    OSV.dev advisory database over HTTPS about package name/version pairs (never your code).
    """
    if not path.is_dir():
        console.print(f"[red]Not a directory: {path}[/red]")
        raise typer.Exit(code=1)

    selected_modules = [m.strip() for m in modules.split(",")] if modules else None
    if selected_modules:
        unknown = set(selected_modules) - set(ALL_LOCAL_SCANNERS)
        if unknown:
            console.print(f"[red]Unknown module(s): {', '.join(sorted(unknown))}[/red]")
            raise typer.Exit(code=1)

    if format not in ("pdf", "html", "json"):
        console.print(f"[red]Unknown format: {format!r}. Use pdf, html, or json.[/red]")
        raise typer.Exit(code=1)

    if language not in SUPPORTED_LANGUAGES:
        console.print(
            f"[red]Unknown language: {language!r}. Available: {', '.join(SUPPORTED_LANGUAGES)}.[/red]"
        )
        raise typer.Exit(code=1)

    total_modules = len(selected_modules) if selected_modules else len(ALL_LOCAL_SCANNERS)
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        overall_task_id = progress.add_task(f"Scanning {path}", total=total_modules)
        on_progress = _make_progress_reporter(progress, overall_task_id)
        result = asyncio.run(
            _scan_local_and_summarize(
                str(path), selected_modules, timeout, ai_summary, language, on_progress
            )
        )

    _print_summary(result)

    for error in result.errors:
        console.print(f"[yellow]Warning:[/yellow] {error}")

    report_path = generate_report(result, output, format, language=language)
    console.print(f"\n[bold green]Report written to {report_path}[/bold green]")


async def _scan_local_and_summarize(
    path: str,
    selected_modules: list[str] | None,
    timeout: float,
    ai_summary: bool,
    language: str,
    on_progress=None,
) -> ScanResult:
    result = await run_local_scan(
        path, modules=selected_modules, timeout=timeout, on_progress=on_progress
    )

    if ai_summary:
        summary, provider_or_error = await generate_executive_summary(result, language=language)
        if summary:
            result.ai_executive_summary = summary
            result.ai_summary_provider = provider_or_error
        else:
            result.errors.append(f"ai_summary: {provider_or_error}")

        translated, translate_error = await translate_findings(result, language=language)
        if not translated and translate_error != "translation not needed for the default language":
            result.errors.append(f"translation: {translate_error}")

    return result


async def _scan_and_summarize(
    target: str,
    selected_modules: list[str] | None,
    timeout: float,
    active_forms: bool,
    ai_summary: bool,
    language: str,
    auth_username: str | None = None,
    auth_password: str | None = None,
    on_progress=None,
) -> ScanResult:
    result = await run_scan(
        target,
        modules=selected_modules,
        timeout=timeout,
        active_forms=active_forms,
        auth_username=auth_username,
        auth_password=auth_password,
        on_progress=on_progress,
    )

    if ai_summary:
        summary, provider_or_error = await generate_executive_summary(result, language=language)
        if summary:
            result.ai_executive_summary = summary
            result.ai_summary_provider = provider_or_error
        else:
            result.errors.append(f"ai_summary: {provider_or_error}")

        translated, translate_error = await translate_findings(result, language=language)
        if not translated and translate_error != "translation not needed for the default language":
            result.errors.append(f"translation: {translate_error}")

    return result


def _print_summary(result) -> None:
    table = Table(title="CyberLens Scan Summary")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for severity, count in result.severity_counts.items():
        table.add_row(severity, str(count))
    console.print(table)
    console.print(f"Passed controls: {len(result.passed_controls)}")


if __name__ == "__main__":
    app()
