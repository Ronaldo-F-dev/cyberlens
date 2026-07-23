"""Renders a ScanResult into a PDF, HTML, or JSON report."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Literal

from jinja2 import Environment, FileSystemLoader, select_autoescape

from cyberlens.core.i18n import DEFAULT_LANGUAGE, get_strings
from cyberlens.core.models import ScanResult, Severity

ReportFormat = Literal["pdf", "html", "json"]

_TEMPLATES_DIR = resources.files("cyberlens.reporting") / "templates"
_STATIC_DIR = resources.files("cyberlens.reporting") / "static"


def render_html(result: ScanResult, language: str = DEFAULT_LANGUAGE) -> str:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(("html", "j2")),
    )
    template = env.get_template("report.html.j2")
    strings = get_strings(language)
    css = (_STATIC_DIR / "report.css").read_text(encoding="utf-8")
    css = css.replace("__CONFIDENTIAL__", strings["confidential"])
    return template.render(
        result=result,
        css=css,
        severity_enum=Severity,
        language=language,
        t=strings,
    )


def generate_report(
    result: ScanResult, output_path: Path, fmt: ReportFormat, language: str = DEFAULT_LANGUAGE
) -> Path:
    """Render `result` to `output_path` in the given format and return the path written.

    `language` only affects PDF/HTML rendering — the JSON export always stays in the
    scan's canonical (English) field names/values.
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if fmt == "json":
        output_path.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        return output_path

    html = render_html(result, language=language)

    if fmt == "html":
        output_path.write_text(html, encoding="utf-8")
        return output_path

    if fmt == "pdf":
        # Imported lazily: WeasyPrint pulls in Pango/Cairo bindings that are
        # only needed for this one code path.
        from weasyprint import HTML

        HTML(string=html).write_pdf(str(output_path))
        return output_path

    raise ValueError(f"Unsupported report format: {fmt!r}")
