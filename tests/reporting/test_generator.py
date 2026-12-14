import json

from cyberlens.core.models import Finding, PassedControl, ScanResult, Severity
from cyberlens.reporting.generator import generate_report, render_html, render_markdown, render_sarif


def _sample_result() -> ScanResult:
    return ScanResult(
        target="https://example.invalid",
        ip="127.0.0.1",
        scan_date="2026-01-01",
        tech_fingerprint={"server_banner": "nginx"},
        findings=[
            Finding(
                id="f1",
                title="Missing CSP",
                severity=Severity.HIGH,
                cvss_score=7.5,
                cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                cwe="CWE-693",
                description="desc",
                evidence="ev",
                impact="impact",
                remediation="fix",
                affected_endpoint="https://example.invalid",
                scanner="headers",
            )
        ],
        passed_controls=[PassedControl(label="TLS", detail="ok", scanner="tls")],
    )


def test_render_html_includes_findings_and_counts():
    html = render_html(_sample_result())
    assert "Missing CSP" in html
    assert "CyberLens" in html or "CONFIDENTIAL" in html


def test_render_html_embeds_screenshot_as_data_uri():
    result = _sample_result()
    result.findings[0].screenshot_base64 = "ZmFrZS1wbmctYnl0ZXM="

    html = render_html(result)

    assert 'src="data:image/png;base64,ZmFrZS1wbmctYnl0ZXM="' in html


def test_render_html_omits_screenshot_section_when_absent():
    html = render_html(_sample_result())
    assert "Evidence (Screenshot)" not in html


def test_render_html_shows_mitre_attack_badge_when_mapped():
    result = _sample_result()
    result.findings[0].id = "sqli-error-based-abc123"

    html = render_html(result)

    assert "MITRE ATT&amp;CK" in html or "MITRE ATT&CK" in html
    assert "T1190" in html
    assert "Exploit Public-Facing Application" in html


def test_render_html_omits_mitre_attack_line_when_unmapped():
    html = render_html(_sample_result())  # id "f1" has no ATT&CK entry
    assert "MITRE ATT&amp;CK" not in html and "MITRE ATT&CK" not in html


def test_render_markdown_shows_mitre_attack_line_when_mapped():
    result = _sample_result()
    result.findings[0].id = "sqli-error-based-abc123"

    md = render_markdown(result)

    assert "MITRE ATT&CK" in md
    assert "T1190" in md


def test_render_html_uses_ai_summary_when_present():
    result = _sample_result()
    result.ai_executive_summary = "This is the AI-written narrative summary."
    result.ai_summary_provider = "OpenRouter (poolside/laguna-s-2.1:free)"

    html = render_html(result)

    assert "This is the AI-written narrative summary." in html


def test_render_html_never_discloses_ai_provider_in_report_body():
    """The report never reveals which (if any) LLM wrote the executive
    summary — that's tracked in ScanResult.ai_summary_provider for the JSON
    export/API consumers, not shown in the PDF/HTML a client reads."""
    result = _sample_result()
    result.ai_executive_summary = "This is the AI-written narrative summary."
    result.ai_summary_provider = "OpenRouter (poolside/laguna-s-2.1:free)"

    html = render_html(result)

    assert "OpenRouter" not in html
    assert "Generated with AI assistance" not in html


def test_render_html_falls_back_to_static_summary_without_ai():
    html = render_html(_sample_result())
    assert "Generated with AI assistance" not in html
    assert "A security audit of" in html


def test_render_html_french():
    html = render_html(_sample_result(), language="fr")
    assert "Rapport de Pentest" in html
    assert 'lang="fr"' in html
    assert "Un audit de sécurité de" in html
    assert "CONFIDENTIEL" in html
    assert "__CONFIDENTIAL__" not in html
    assert "CyberLens \\2014 Confidential" not in html


def test_render_html_defaults_to_english():
    html = render_html(_sample_result())
    assert 'lang="en"' in html
    assert "Pentest Report" in html


def test_generate_report_pdf_french(tmp_path):
    path = generate_report(_sample_result(), tmp_path / "report_fr.pdf", "pdf", language="fr")
    assert path.exists()
    assert path.read_bytes().startswith(b"%PDF")


def test_generate_report_json(tmp_path):
    path = generate_report(_sample_result(), tmp_path / "report.json", "json")
    data = json.loads(path.read_text())
    assert data["target"] == "https://example.invalid"
    assert data["findings"][0]["id"] == "f1"


def test_generate_report_html(tmp_path):
    path = generate_report(_sample_result(), tmp_path / "report.html", "html")
    assert path.exists()
    assert "Missing CSP" in path.read_text()


def test_generate_report_pdf(tmp_path):
    path = generate_report(_sample_result(), tmp_path / "report.pdf", "pdf")
    assert path.exists()
    assert path.stat().st_size > 1000
    assert path.read_bytes().startswith(b"%PDF")


def test_render_sarif_structure():
    sarif = render_sarif(_sample_result())

    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CyberLens"
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["id"] == "f1"
    assert rule["name"] == "Missing CSP"

    result = run["results"][0]
    assert result["ruleId"] == "f1"
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "https://example.invalid"
    )
    assert result["properties"]["severity"] == "HIGH"


def test_render_sarif_includes_mitre_attack_mapping():
    result = _sample_result()
    result.findings.append(
        Finding(
            id="sqli-error-based-abc123",
            title="SQL Injection (Error-Based)",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            description="desc",
            scanner="sqli",
        )
    )

    sarif = render_sarif(result)

    run_rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    sqli_rule = next(r for r in run_rules if r["id"] == "sqli-error-based-abc123")
    assert "attack:T1190" in sqli_rule["properties"]["tags"]

    sqli_result = next(
        r for r in sarif["runs"][0]["results"] if r["ruleId"] == "sqli-error-based-abc123"
    )
    assert sqli_result["properties"]["mitreAttack"] == [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "TA0001 Initial Access"}
    ]

    # The pre-existing sample finding ("f1") has no mapping — stays an empty list,
    # not an error.
    missing_rule = next(r for r in run_rules if r["id"] == "f1")
    assert "properties" in missing_rule
    first_result = sarif["runs"][0]["results"][0]
    assert first_result["properties"]["mitreAttack"] == []


def test_render_sarif_deduplicates_rules_across_repeated_finding_ids():
    result = _sample_result()
    result.findings.append(result.findings[0].model_copy())

    sarif = render_sarif(result)

    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 1
    assert len(sarif["runs"][0]["results"]) == 2


def test_generate_report_sarif(tmp_path):
    path = generate_report(_sample_result(), tmp_path / "report.sarif", "sarif")
    data = json.loads(path.read_text())
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["ruleId"] == "f1"


def test_render_markdown_includes_findings_and_counts():
    md = render_markdown(_sample_result())
    assert "Missing CSP" in md
    assert "# CyberLens" in md


def test_render_markdown_tables_have_no_blank_lines_between_rows():
    result = _sample_result()
    result.passed_controls.append(PassedControl(label="HSTS", detail="present", scanner="headers"))
    md = render_markdown(result)

    lines = md.splitlines()
    table_start = next(i for i, line in enumerate(lines) if line == "|---|---|---|")
    # The two passed-control rows must be on consecutive lines — a blank line
    # in between would split a Markdown table in two (or drop the body
    # entirely) instead of rendering as one table.
    assert lines[table_start + 1].startswith("| OK |")
    assert lines[table_start + 2].startswith("| OK |")


def test_render_markdown_escapes_html_in_finding_fields():
    result = _sample_result()
    result.findings[0].title = "XSS via '<script>alert(1)</script>'"
    result.findings[0].description = "Reflected: <img src=x onerror=alert(1)>"

    md = render_markdown(result)

    assert "<script>" not in md
    assert "&lt;script&gt;" in md
    assert "<img" not in md


def test_render_markdown_leaves_evidence_verbatim_inside_code_fence():
    """Evidence is deliberately not HTML-escaped — it's shown inside a fenced
    code block, which Markdown renders as literal text either way, and pentest
    evidence needs to stay byte-for-byte faithful to what was actually sent/seen."""
    result = _sample_result()
    result.findings[0].evidence = "GET /?q=<script>alert(1)</script> -> reflected raw"

    md = render_markdown(result)

    assert "GET /?q=<script>alert(1)</script> -> reflected raw" in md


def test_render_markdown_french():
    md = render_markdown(_sample_result(), language="fr")
    assert "Rapport de Pentest" in md
    assert "Audit de Sécurité" in md


def test_generate_report_markdown(tmp_path):
    path = generate_report(_sample_result(), tmp_path / "report.md", "md")
    text = path.read_text()
    assert "Missing CSP" in text
    assert "|---|---|" in text
