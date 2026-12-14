"""Renders a ScanResult into a PDF, HTML, JSON, or SARIF report."""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any, Literal

from jinja2 import Environment, FileSystemLoader, select_autoescape

from cyberlens import __version__
from cyberlens.core.i18n import DEFAULT_LANGUAGE, get_strings
from cyberlens.core.models import ScanResult, Severity

ReportFormat = Literal["pdf", "html", "json", "sarif", "md"]

_TEMPLATES_DIR = resources.files("cyberlens.reporting") / "templates"
_STATIC_DIR = resources.files("cyberlens.reporting") / "static"

_MD_ENV = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=False,  # Markdown, not HTML — no entity-escaping wanted
    # No trim_blocks/lstrip_blocks: those strip the newline after *any* tag,
    # including inline `{% if %}` used mid-sentence — not just the
    # block-structuring ones report.md.j2 actually wants tidied up. The
    # extra blank lines block tags leave behind are collapsed by
    # render_markdown() after rendering instead.
)

_BLANK_LINE_RUN_RE = re.compile(r"\n{3,}")


def _mdsafe(value: object) -> str:
    """Neutralize embedded HTML in a value interpolated into the Markdown
    report (finding titles/descriptions/impact/remediation/endpoints, form
    fields, tech fingerprint values, ...). Several finding fields routinely
    contain attacker-influenced text verbatim — an XSS finding's evidence,
    a reflected parameter name, a page title — and some Markdown renderers
    (GitHub included) render inline raw HTML, so an unescaped '<script>'
    would go live when the report is viewed there. `select_autoescape`
    gives the HTML/PDF report this for free; Markdown needs autoescape off
    overall (see `_MD_ENV` above), so this does it by hand instead.
    """
    text = str(value)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _mdcell(value: object) -> str:
    """`_mdsafe` plus Markdown-table-cell escaping: an unescaped `|` would
    be parsed as a new column, and a literal newline would break the row."""
    text = _mdsafe(value)
    return text.replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


_MD_ENV.filters["mdsafe"] = _mdsafe
_MD_ENV.filters["mdcell"] = _mdcell

# SARIF has no INFO level of its own — "note" is the closest fit for a
# purely informational result (e.g. crawler's discovered-site-map finding).
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(result: ScanResult) -> dict[str, Any]:
    """Render `result` as a SARIF 2.1.0 log, for CI systems (e.g. GitHub Code
    Scanning) that ingest static/dynamic analysis results directly instead of
    a human-facing report. `Finding.affected_endpoint`/`target` become the
    result's location URI — SARIF's `artifactLocation.uri` is not required to
    be a repository file, and there is no notion of file/line for a live
    network finding the way there is for source-code analysis.
    """
    rule_ids_seen: dict[str, None] = {}
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for finding in result.findings:
        rule_id = finding.id
        attack_tags = [f"attack:{t.id}" for t in finding.attack_techniques]
        if rule_id not in rule_ids_seen:
            rule_ids_seen[rule_id] = None
            rules.append(
                {
                    "id": rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "help": {"text": finding.remediation or finding.description},
                    "properties": {
                        "tags": ([finding.cwe] if finding.cwe else []) + attack_tags
                    },
                }
            )

        uri = finding.affected_endpoint or result.target
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": finding.description},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": uri}}}
                ],
                "properties": {
                    "severity": finding.severity.value,
                    "cvssScore": finding.cvss_score,
                    "scanner": finding.scanner,
                    "mitreAttack": [
                        {
                            "id": t.id,
                            "name": t.name,
                            "tactic": f"{t.tactic_id} {t.tactic_name}",
                        }
                        for t in finding.attack_techniques
                    ],
                },
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CyberLens",
                        "version": __version__,
                        "informationUri": "https://github.com/cyberlens",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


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


def render_markdown(result: ScanResult, language: str = DEFAULT_LANGUAGE) -> str:
    """Render `result` as a Markdown report — same section structure and
    translation strings as `render_html`, for a plain-text-friendly report
    (readable in a terminal/editor/GitHub, diffable in version control)
    without needing WeasyPrint or a browser to view it.
    """
    template = _MD_ENV.get_template("report.md.j2")
    strings = get_strings(language)
    rendered = template.render(result=result, language=language, t=strings)
    # Block tags (if/for) each leave a blank line behind even when their
    # branch renders nothing — collapse runs of 3+ newlines down to one
    # blank line rather than fighting Jinja's whitespace control for it.
    return _BLANK_LINE_RUN_RE.sub("\n\n", rendered).strip() + "\n"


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

    if fmt == "sarif":
        output_path.write_text(json.dumps(render_sarif(result), indent=2), encoding="utf-8")
        return output_path

    if fmt == "md":
        output_path.write_text(render_markdown(result, language=language), encoding="utf-8")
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
