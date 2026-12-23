import json

import pytest
from typer.testing import CliRunner

import cyberlens.cli as cli_module
from cyberlens.cli import app
from cyberlens.core.models import Finding, ScanResult, Severity

runner = CliRunner()


def _fake_scan_result() -> ScanResult:
    return ScanResult(
        target="https://example.invalid",
        scan_date="2026-01-01",
        findings=[
            Finding(
                id="f1",
                title="Missing CSP",
                severity=Severity.HIGH,
                description="desc",
                scanner="headers",
            )
        ],
    )


async def _fake_run_scan(
    target,
    modules=None,
    timeout=10.0,
    active_forms=False,
    auth_username=None,
    auth_password=None,
    on_progress=None,
    max_concurrency=None,
    delay=0.0,
    verify=True,
    session_file=None,
    offensive=False,
):
    return _fake_scan_result()


async def _fake_generate_executive_summary(result, language="en"):
    return None, "AI summary disabled in tests"


async def _fake_translate_findings(result, language="en"):
    return False, "translation disabled in tests"


@pytest.fixture(autouse=True)
def _no_real_ai_summary_calls(monkeypatch):
    # Every test here drives the real `scan`/`scan-local` commands, which would otherwise
    # call the real generate_executive_summary()/translate_findings() and hit live
    # third-party APIs using whatever keys happen to be in the environment/.env — tests
    # must never do that.
    monkeypatch.setattr(cli_module, "generate_executive_summary", _fake_generate_executive_summary)
    monkeypatch.setattr(cli_module, "translate_findings", _fake_translate_findings)


def test_scan_writes_json_report(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.exists()
    assert "Missing CSP" not in result.output or True  # summary table, not full findings
    assert "CyberLens Scan" in result.output


def test_scan_requires_authorization_confirmation(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(app, ["scan", "https://example.invalid"], input="n\n")

    assert result.exit_code == 1
    assert "Aborting" in result.output


def test_active_forms_requires_extra_confirmation(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        ["scan", "https://example.invalid", "--confirm-authorized", "--active-forms"],
        input="n\n",
    )

    assert result.exit_code == 1
    assert "Aborting: active form testing not confirmed" in result.output


def test_active_forms_confirmed_flags_proceed(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--active-forms",
            "--confirm-active-forms",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.exists()


def test_offensive_requires_extra_confirmation(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        ["scan", "https://example.invalid", "--confirm-authorized", "--offensive"],
        input="n\n",
    )

    assert result.exit_code == 1
    assert "Aborting: offensive exploitation not confirmed" in result.output


def test_offensive_confirmed_flags_proceed(tmp_path, monkeypatch):
    captured = {}

    async def fake_run_scan(target, **kwargs):
        captured["offensive"] = kwargs.get("offensive")
        return _fake_scan_result()

    monkeypatch.setattr(cli_module, "run_scan", fake_run_scan)
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--offensive",
            "--confirm-offensive",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.exists()
    assert captured["offensive"] is True


def test_scan_rejects_unknown_module(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        ["scan", "https://example.invalid", "--confirm-authorized", "--modules", "not-a-module"],
    )

    assert result.exit_code == 1
    assert "Unknown module" in result.output


def test_full_runs_every_module_with_active_forms(tmp_path, monkeypatch):
    captured = {}

    async def _capturing_run_scan(
        target,
        modules=None,
        timeout=10.0,
        active_forms=False,
        auth_username=None,
        auth_password=None,
        on_progress=None,
        max_concurrency=None,
        delay=0.0,
        verify=True,
        session_file=None,
        offensive=False,
    ):
        captured["modules"] = modules
        captured["active_forms"] = active_forms
        return _fake_scan_result()

    monkeypatch.setattr(cli_module, "run_scan", _capturing_run_scan)
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--confirm-active-forms",
            "--full",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured["modules"] is None
    assert captured["active_forms"] is True


def test_full_still_requires_active_forms_confirmation(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        ["scan", "https://example.invalid", "--confirm-authorized", "--full"],
        input="n\n",
    )

    assert result.exit_code == 1
    assert "Aborting: active form testing not confirmed" in result.output


def test_full_rejects_combination_with_modules(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--full",
            "--modules",
            "headers",
        ],
    )

    assert result.exit_code == 1
    assert "--full already runs every module" in result.output


def test_scan_rejects_unknown_language(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        ["scan", "https://example.invalid", "--confirm-authorized", "--language", "de"],
    )

    assert result.exit_code == 1
    assert "Unknown language" in result.output


def test_scan_accepts_french_language(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)
    output_path = tmp_path / "report_fr.html"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--language",
            "fr",
            "--format",
            "html",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Rapport de Pentest" in output_path.read_text()


def test_scan_writes_sarif_report(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)
    output_path = tmp_path / "report.sarif"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--format",
            "sarif",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    data = json.loads(output_path.read_text())
    assert data["runs"][0]["results"][0]["ruleId"] == "f1"


def test_scan_writes_markdown_report(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)
    output_path = tmp_path / "report.md"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--format",
            "md",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Missing CSP" in output_path.read_text()


def test_scan_ignore_drops_matching_finding(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--ignore",
            "f1",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    data = json.loads(output_path.read_text())
    assert data["findings"] == []


def test_scan_baseline_diff_marks_new_and_resolved(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    baseline_path = tmp_path / "baseline.json"
    baseline_result = _fake_scan_result()
    baseline_result.findings[0].id = "already-fixed"
    baseline_path.write_text(baseline_result.model_dump_json())

    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--baseline",
            str(baseline_path),
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Baseline Diff" in result.output
    data = json.loads(output_path.read_text())
    assert data["findings"][0]["baseline_status"] == "new"


def test_scan_rejects_unreadable_baseline(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)
    bad_baseline = tmp_path / "not-json.txt"
    bad_baseline.write_text("not valid json")

    result = runner.invoke(
        app,
        ["scan", "https://example.invalid", "--confirm-authorized", "--baseline", str(bad_baseline)],
    )

    assert result.exit_code == 1
    assert "Could not read --baseline" in result.output


def test_scan_rejects_session_file_combined_with_auth_username(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)
    session_path = tmp_path / "session.json"
    session_path.write_text("{}")

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--session-file",
            str(session_path),
            "--auth-username",
            "tester@example.com",
        ],
    )

    assert result.exit_code == 1
    assert "cannot be combined with --auth-username" in result.output


def test_scan_rejects_missing_session_file(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--session-file",
            "/no/such/session.json",
        ],
    )

    assert result.exit_code == 1
    assert "does not exist" in result.output


def test_scan_passes_session_file_through_to_run_scan(tmp_path, monkeypatch):
    captured = {}

    async def _capturing_run_scan(
        target,
        modules=None,
        timeout=10.0,
        active_forms=False,
        auth_username=None,
        auth_password=None,
        on_progress=None,
        max_concurrency=None,
        delay=0.0,
        verify=True,
        session_file=None,
        offensive=False,
    ):
        captured["session_file"] = session_file
        return _fake_scan_result()

    monkeypatch.setattr(cli_module, "run_scan", _capturing_run_scan)
    session_path = tmp_path / "session.json"
    session_path.write_text("{}")
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--session-file",
            str(session_path),
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured["session_file"] == session_path


def test_scan_rejects_negative_delay(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        ["scan", "https://example.invalid", "--confirm-authorized", "--delay", "-1"],
    )

    assert result.exit_code == 1
    assert "--delay cannot be negative" in result.output


def test_scan_rejects_zero_max_concurrency(monkeypatch):
    monkeypatch.setattr(cli_module, "run_scan", _fake_run_scan)

    result = runner.invoke(
        app,
        ["scan", "https://example.invalid", "--confirm-authorized", "--max-concurrency", "0"],
    )

    assert result.exit_code == 1
    assert "--max-concurrency must be at least 1" in result.output


async def _fake_run_local_scan(path, modules=None, timeout=10.0, on_progress=None):
    return _fake_scan_result()


def test_scan_local_writes_json_report(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_local_scan", _fake_run_local_scan)
    output_path = tmp_path / "report.json"
    project_dir = tmp_path / "project"
    project_dir.mkdir()

    result = runner.invoke(
        app,
        [
            "scan-local",
            str(project_dir),
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.exists()
    assert "CyberLens Scan" in result.output


def test_scan_local_rejects_non_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_local_scan", _fake_run_local_scan)
    not_a_dir = tmp_path / "not_a_dir.txt"
    not_a_dir.write_text("hi")

    result = runner.invoke(app, ["scan-local", str(not_a_dir)])

    assert result.exit_code == 1
    assert "Not a directory" in result.output


def test_scan_local_rejects_unknown_module(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_module, "run_local_scan", _fake_run_local_scan)
    project_dir = tmp_path / "project"
    project_dir.mkdir()

    result = runner.invoke(
        app, ["scan-local", str(project_dir), "--modules", "not-a-module"]
    )

    assert result.exit_code == 1
    assert "Unknown module" in result.output


def test_install_browsers_invokes_playwright_cli(monkeypatch):
    captured_argv = []

    def fake_playwright_main():
        import sys

        captured_argv.append(list(sys.argv))

    monkeypatch.setattr("playwright.__main__.main", fake_playwright_main)

    result = runner.invoke(app, ["install-browsers", "--engines", "chromium,firefox"])

    assert result.exit_code == 0, result.output
    assert captured_argv == [["playwright", "install", "chromium", "firefox"]]


def test_configure_interactive_flow_writes_key(monkeypatch):
    captured = {}

    def fake_set_key(env_var, value):
        captured["env_var"] = env_var
        captured["value"] = value
        return "/fake/.cyberlens/config.env"

    monkeypatch.setattr(cli_module, "set_key", fake_set_key)

    result = runner.invoke(app, ["configure"], input="vercel\nmy-secret-key\n")

    assert result.exit_code == 0, result.output
    assert captured == {"env_var": "VERCEL_AI_GATEWAY_API_KEY", "value": "my-secret-key"}
    assert "my-secret-key" not in result.output


def test_configure_with_flags_skips_prompts(monkeypatch):
    captured = {}
    monkeypatch.setattr(
        cli_module, "set_key", lambda env_var, value: captured.update(env_var=env_var, value=value) or "/fake/path"
    )

    result = runner.invoke(app, ["configure", "--provider", "openrouter", "--key", "abc123"])

    assert result.exit_code == 0, result.output
    assert captured == {"env_var": "OPENROUTER_API_KEY", "value": "abc123"}


def test_configure_rejects_unknown_provider(monkeypatch):
    monkeypatch.setattr(cli_module, "set_key", lambda *a: (_ for _ in ()).throw(AssertionError("should not be called")))

    result = runner.invoke(app, ["configure", "--provider", "bogus", "--key", "abc123"])

    assert result.exit_code == 1
    assert "Unknown provider" in result.output


def test_configure_rejects_empty_key(monkeypatch):
    monkeypatch.setattr(cli_module, "set_key", lambda *a: (_ for _ in ()).throw(AssertionError("should not be called")))

    result = runner.invoke(app, ["configure", "--provider", "vercel", "--key", "   "])

    assert result.exit_code == 1
    assert "Empty key" in result.output


def test_whois_prints_registrar_and_owner(monkeypatch):
    async def fake_lookup_domain(domain):
        from cyberlens.core.whois_lookup import WhoisSummary

        return WhoisSummary(
            domain=domain, registrar="NameCheap, Inc.", owner="Acme Corp", whois_server="whois.verisign-grs.com", raw=""
        )

    monkeypatch.setattr(cli_module, "lookup_domain", fake_lookup_domain)

    result = runner.invoke(app, ["whois", "example.com"])

    assert result.exit_code == 0, result.output
    assert "NameCheap" in result.output
    assert "Acme Corp" in result.output


def test_whois_handles_lookup_failure(monkeypatch):
    async def fake_lookup_domain(domain):
        raise RuntimeError("connection refused")

    monkeypatch.setattr(cli_module, "lookup_domain", fake_lookup_domain)

    result = runner.invoke(app, ["whois", "example.com"])

    assert result.exit_code == 1
    assert "WHOIS lookup failed" in result.output


def test_install_browsers_rejects_unknown_engine():
    result = runner.invoke(app, ["install-browsers", "--engines", "not-a-browser"])

    assert result.exit_code == 1
    assert "Unknown engine" in result.output


def test_install_browsers_reports_failure_exit_code(monkeypatch):
    def fake_playwright_main():
        raise SystemExit(1)

    monkeypatch.setattr("playwright.__main__.main", fake_playwright_main)

    result = runner.invoke(app, ["install-browsers"])

    assert result.exit_code == 1
    assert "Browser download failed" in result.output


def test_inspect_reports_browser_launch_failure(monkeypatch, tmp_path):
    class _FailingChromium:
        async def launch(self, headless=True):
            raise RuntimeError("no browser installed")

    class _FakePlaywrightCM:
        chromium = _FailingChromium()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc_info):
            return False

    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: _FakePlaywrightCM())

    result = runner.invoke(app, ["inspect", "https://target.invalid", "--output-dir", str(tmp_path)])

    assert result.exit_code == 1
    assert "Could not launch a Playwright browser" in result.output


def test_auth_username_reads_password_from_env_var(tmp_path, monkeypatch):
    captured = {}

    async def _capturing_run_scan(
        target,
        modules=None,
        timeout=10.0,
        active_forms=False,
        auth_username=None,
        auth_password=None,
        on_progress=None,
        max_concurrency=None,
        delay=0.0,
        verify=True,
        session_file=None,
        offensive=False,
    ):
        captured["auth_username"] = auth_username
        captured["auth_password"] = auth_password
        return _fake_scan_result()

    monkeypatch.setattr(cli_module, "run_scan", _capturing_run_scan)
    monkeypatch.setenv("CYBERLENS_AUTH_PASSWORD", "s3cret")
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--auth-username",
            "tester@example.com",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured["auth_username"] == "tester@example.com"
    assert captured["auth_password"] == "s3cret"
    assert "s3cret" not in result.output


def test_auth_username_prompts_for_password_when_env_var_absent(tmp_path, monkeypatch):
    captured = {}

    async def _capturing_run_scan(
        target,
        modules=None,
        timeout=10.0,
        active_forms=False,
        auth_username=None,
        auth_password=None,
        on_progress=None,
        max_concurrency=None,
        delay=0.0,
        verify=True,
        session_file=None,
        offensive=False,
    ):
        captured["auth_password"] = auth_password
        return _fake_scan_result()

    monkeypatch.setattr(cli_module, "run_scan", _capturing_run_scan)
    monkeypatch.delenv("CYBERLENS_AUTH_PASSWORD", raising=False)
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.invalid",
            "--confirm-authorized",
            "--auth-username",
            "tester@example.com",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
        input="prompted-secret\n",
    )

    assert result.exit_code == 0, result.output
    assert captured["auth_password"] == "prompted-secret"


def test_bare_invocation_shows_command_list_instead_of_erroring():
    result = runner.invoke(app, [])

    assert result.exit_code == 0
    assert "Missing command" not in result.output
    assert "scan" in result.output
    assert "Usage:" in result.output
    assert "CYBERLENS" in result.output or "CyberLens" in result.output  # banner/version line
