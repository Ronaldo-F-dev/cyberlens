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
from rich.prompt import Prompt
from rich.table import Table

from cyberlens import __version__
from cyberlens.core.ai_summary import PROVIDERS, generate_executive_summary, set_key, translate_findings
from cyberlens.core.engine import ALL_SCANNERS, run_scan
from cyberlens.core.i18n import DEFAULT_LANGUAGE, SUPPORTED_LANGUAGES
from cyberlens.core.models import ScanResult
from cyberlens.core.whois_lookup import lookup_domain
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


@app.command("configure")
def configure(
    provider: str = typer.Option(
        None,
        "--provider",
        help=f"One of: {', '.join(PROVIDERS)} — otherwise, an interactive choice is prompted.",
    ),
    key: str = typer.Option(
        None,
        "--key",
        help="The API key itself — otherwise, a hidden interactive prompt is used. Never pass "
        "this on a shared machine (it would end up in shell history); prefer the interactive "
        "prompt there.",
    ),
) -> None:
    """Store an AI-provider API key in ~/.cyberlens/config.env, so `cyberlens scan`'s AI
    executive summary is configured without hand-editing a file.

    Interactive by default: choose a provider, then paste the key (hidden input). Both
    --provider/--key accept being set non-interactively (e.g. from a script), but the key is
    still better left to the prompt outside of automation, for the shell-history reason above.
    """
    if provider is None:
        console.print("[bold]Which provider do you want to configure?[/bold]\n")
        for slug, (_, label) in PROVIDERS.items():
            console.print(f"  [cyan]{slug}[/cyan] — {label}")
        console.print()
        provider = Prompt.ask("Provider", console=console, choices=list(PROVIDERS), default="openrouter")

    if provider not in PROVIDERS:
        console.print(f"[red]Unknown provider: {provider!r}. Available: {', '.join(PROVIDERS)}.[/red]")
        raise typer.Exit(code=1)

    env_var, label = PROVIDERS[provider]

    if key is None:
        key = typer.prompt(f"API key for {label}", hide_input=True)
    key = key.strip()

    if not key:
        console.print("[red]Empty key — nothing was saved.[/red]")
        raise typer.Exit(code=1)

    path = set_key(env_var, key)
    console.print(f"\n[bold green]✓[/bold green] {env_var} saved to {path}")
    console.print("[dim]This file is restricted to your user only (chmod 600) — never share or commit it.[/dim]")


@app.command("whois")
def whois_command(
    domain: str = typer.Argument(..., help="Domain name to look up, e.g. example.com"),
) -> None:
    """Look up just the registrar and registrant/owner of a domain name via WHOIS.

    No authorization confirmation needed (unlike `scan`) — a WHOIS query is a normal,
    non-intrusive lookup against a public directory service, the same category as a DNS
    lookup. Best-effort: WHOIS response formats vary per registry with no common schema,
    and most gTLD registrations show a redacted/proxied owner by default since ICANN's
    2018 privacy policy — an empty "Owner" field usually means that, not a failed lookup.
    """
    try:
        summary = asyncio.run(lookup_domain(domain))
    except Exception as exc:
        console.print(f"[red]WHOIS lookup failed: {exc}[/red]")
        raise typer.Exit(code=1)

    table = Table(title=f"WHOIS — {summary.domain}")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Registrar", summary.registrar or "[dim]not found[/dim]")
    table.add_row("Owner", summary.owner or "[dim]not available (often redacted for privacy)[/dim]")
    if summary.whois_server:
        table.add_row("WHOIS server queried", summary.whois_server)
    console.print(table)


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

_OFFENSIVE_DISCLAIMER = (
    "[bold red]--offensive enabled:[/bold red] for findings CyberLens has already "
    "CONFIRMED (currently: UNION-based SQL injection), it goes one bounded step further "
    "to prove real-world impact — e.g. extracting the database's own version banner. It "
    "never reads application/customer data, never writes/modifies/deletes anything, and "
    "only runs against findings already proven exploitable earlier in the same scan. See "
    "core/exploitation.py for exactly what each check does."
)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target base URL, e.g. https://example.com"),
    output: Path = typer.Option(Path("report.pdf"), "--output", "-o", help="Report output path."),
    format: str = typer.Option("pdf", "--format", "-f", help="Report format: pdf, html, json, sarif, or md."),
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
    offensive: bool = typer.Option(
        False,
        "--offensive",
        help="For already-CONFIRMED findings, go one bounded step further to prove real "
        "impact (currently: extract the DB version banner via a confirmed UNION-based "
        "SQL injection). See the printed disclaimer before enabling.",
    ),
    confirm_offensive: bool = typer.Option(
        False,
        "--confirm-offensive",
        help="Confirm bounded offensive exploitation for --offensive (skips the interactive prompt).",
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
    session_file: Path = typer.Option(
        None,
        "--session-file",
        help="Scan as an already-authenticated user, from a session you captured by "
        "logging in yourself in a real browser — for logins --auth-username can't get "
        "through (SSO, MFA, a CAPTCHA). Pass a Playwright storage_state JSON file, e.g. "
        "from `playwright codegen --save-storage=session.json <url>` (log in in the "
        "window that opens, then close it). Cannot be combined with --auth-username.",
    ),
    delay: float = typer.Option(
        0.0,
        "--delay",
        help="Seconds to wait before each httpx-based request (headers/tls/discovery/"
        "injection scanners, ...). Default 0 (no delay). Use this to stay under a "
        "target's own rate limiting instead of tripping it mid-scan.",
    ),
    max_concurrency: int = typer.Option(
        None,
        "--max-concurrency",
        help="Cap how many httpx-based requests may be in flight at once across the whole "
        "scan (default: unlimited). Browser-driven scanners (storage/clickjacking/xss/"
        "crawler/account_creation) are unaffected — see README.",
    ),
    baseline: Path = typer.Option(
        None,
        "--baseline",
        help="Path to a previous JSON report (from --format json) to diff this scan against. "
        "Marks each finding as new or pre-existing and prints a summary of new/resolved "
        "findings — useful for CI regression tracking across repeated scans of the same "
        "target.",
    ),
    ignore: list[str] = typer.Option(
        [],
        "--ignore",
        help="Finding ID to drop from the results before reporting (repeatable). Use for "
        "accepted-risk findings or confirmed false positives you don't want to see again.",
    ),
    verify: bool = typer.Option(
        True,
        "--verify/--no-verify",
        help="Re-probe heuristic findings (currently the boolean-blind SQLi/NoSQLi checks) "
        "with a fresh, independent request before reporting, marking each as reproduced, "
        "not reproduced, or failed to re-probe — never dropped automatically either way. "
        "A handful of extra requests already sent once during the scan, not new attack "
        "surface. Disable for a slightly faster scan.",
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

    if offensive:
        console.print(_OFFENSIVE_DISCLAIMER)
        if not confirm_offensive:
            proceed = typer.confirm("Perform bounded offensive exploitation on confirmed findings?")
            if not proceed:
                console.print("[red]Aborting: offensive exploitation not confirmed.[/red]")
                raise typer.Exit(code=1)

    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"

    selected_modules = [m.strip() for m in modules.split(",")] if modules else None
    if selected_modules:
        unknown = set(selected_modules) - set(ALL_SCANNERS)
        if unknown:
            console.print(f"[red]Unknown module(s): {', '.join(sorted(unknown))}[/red]")
            raise typer.Exit(code=1)

    if format not in ("pdf", "html", "json", "sarif", "md"):
        console.print(f"[red]Unknown format: {format!r}. Use pdf, html, json, sarif, or md.[/red]")
        raise typer.Exit(code=1)

    if language not in SUPPORTED_LANGUAGES:
        console.print(
            f"[red]Unknown language: {language!r}. Available: {', '.join(SUPPORTED_LANGUAGES)}.[/red]"
        )
        raise typer.Exit(code=1)

    if max_concurrency is not None and max_concurrency < 1:
        console.print("[red]--max-concurrency must be at least 1.[/red]")
        raise typer.Exit(code=1)

    if delay < 0:
        console.print("[red]--delay cannot be negative.[/red]")
        raise typer.Exit(code=1)

    if session_file is not None and auth_username:
        console.print("[red]--session-file cannot be combined with --auth-username.[/red]")
        raise typer.Exit(code=1)

    if session_file is not None and not session_file.is_file():
        console.print(f"[red]--session-file {session_file} does not exist.[/red]")
        raise typer.Exit(code=1)

    baseline_result = None
    if baseline is not None:
        try:
            baseline_result = ScanResult.model_validate_json(baseline.read_text(encoding="utf-8"))
        except Exception as exc:
            console.print(f"[red]Could not read --baseline {baseline}: {exc}[/red]")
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
                max_concurrency,
                delay,
                verify,
                session_file,
                offensive,
            )
        )

    _apply_ignore(result, ignore)
    if baseline_result is not None:
        _print_baseline_diff(result, baseline_result)

    _print_summary(result)

    for error in result.errors:
        console.print(f"[yellow]Warning:[/yellow] {error}")

    report_path = generate_report(result, output, format, language=language)
    console.print(f"\n[bold green]Report written to {report_path}[/bold green]")


@app.command("scan-local")
def scan_local(
    path: Path = typer.Argument(..., help="Path to the local project directory to scan."),
    output: Path = typer.Option(Path("report.pdf"), "--output", "-o", help="Report output path."),
    format: str = typer.Option("pdf", "--format", "-f", help="Report format: pdf, html, json, sarif, or md."),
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
    baseline: Path = typer.Option(
        None,
        "--baseline",
        help="Path to a previous JSON report (from --format json) to diff this scan against. "
        "Marks each finding as new or pre-existing and prints a summary of new/resolved "
        "findings — useful for CI regression tracking across repeated scans of the same "
        "project.",
    ),
    ignore: list[str] = typer.Option(
        [],
        "--ignore",
        help="Finding ID to drop from the results before reporting (repeatable). Use for "
        "accepted-risk findings or confirmed false positives you don't want to see again.",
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

    if format not in ("pdf", "html", "json", "sarif", "md"):
        console.print(f"[red]Unknown format: {format!r}. Use pdf, html, json, sarif, or md.[/red]")
        raise typer.Exit(code=1)

    if language not in SUPPORTED_LANGUAGES:
        console.print(
            f"[red]Unknown language: {language!r}. Available: {', '.join(SUPPORTED_LANGUAGES)}.[/red]"
        )
        raise typer.Exit(code=1)

    baseline_result = None
    if baseline is not None:
        try:
            baseline_result = ScanResult.model_validate_json(baseline.read_text(encoding="utf-8"))
        except Exception as exc:
            console.print(f"[red]Could not read --baseline {baseline}: {exc}[/red]")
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

    _apply_ignore(result, ignore)
    if baseline_result is not None:
        _print_baseline_diff(result, baseline_result)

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
    max_concurrency: int | None = None,
    delay: float = 0.0,
    verify: bool = True,
    session_file: Path | None = None,
    offensive: bool = False,
) -> ScanResult:
    result = await run_scan(
        target,
        modules=selected_modules,
        timeout=timeout,
        active_forms=active_forms,
        auth_username=auth_username,
        auth_password=auth_password,
        session_file=session_file,
        on_progress=on_progress,
        max_concurrency=max_concurrency,
        delay=delay,
        verify=verify,
        offensive=offensive,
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


def _apply_ignore(result: ScanResult, ignore_ids: list[str]) -> None:
    """Drop findings whose `id` is in `ignore_ids` (accepted-risk / confirmed false
    positives) from `result` in place, before the report or a baseline diff sees them."""
    if not ignore_ids:
        return
    ignore_set = set(ignore_ids)
    result.findings = [f for f in result.findings if f.id not in ignore_set]


def _print_baseline_diff(result: ScanResult, baseline_result: ScanResult) -> None:
    """Mark each finding in `result` as 'new' or 'existing' relative to
    `baseline_result` (a previous scan's JSON report), and print a summary table —
    the CI regression-tracking use case `--baseline` exists for."""
    baseline_ids = {f.id for f in baseline_result.findings}
    current_ids = {f.id for f in result.findings}

    new_count = 0
    for finding in result.findings:
        if finding.id in baseline_ids:
            finding.baseline_status = "existing"
        else:
            finding.baseline_status = "new"
            new_count += 1
    resolved_count = len(baseline_ids - current_ids)

    table = Table(title="Baseline Diff")
    table.add_column("Status")
    table.add_column("Count", justify="right")
    table.add_row("New", str(new_count))
    table.add_row("Existing (also in baseline)", str(len(current_ids) - new_count))
    table.add_row("Resolved (in baseline, not found now)", str(resolved_count))
    console.print(table)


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
