"""CyberLens command-line entrypoint."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pyfiglet
import typer
from rich.console import Console
from rich.table import Table

from cyberlens import __version__
from cyberlens.core.engine import ALL_SCANNERS, run_scan
from cyberlens.reporting.generator import generate_report

app = typer.Typer(add_completion=False, help="CyberLens — automated web/API security scanner.")
console = Console()


def _print_banner() -> None:
    banner = pyfiglet.figlet_format("CYBERLENS", font="ansi_shadow")
    console.print(f"[bold red]{banner}[/bold red]", highlight=False)
    console.print(f"[dim]v{__version__} — Application Security & Attack Surface Scanner[/dim]\n")


@app.callback()
def main() -> None:
    """CyberLens — automated web/API security scanner."""
    _print_banner()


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
) -> None:
    """Scan TARGET and write a security report to OUTPUT."""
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

    with console.status(f"[bold green]Scanning {target}..."):
        result = asyncio.run(
            run_scan(target, modules=selected_modules, timeout=timeout, active_forms=active_forms)
        )

    _print_summary(result)

    for error in result.errors:
        console.print(f"[yellow]Warning:[/yellow] {error}")

    report_path = generate_report(result, output, format)
    console.print(f"\n[bold green]Report written to {report_path}[/bold green]")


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
