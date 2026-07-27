"""Tests for the AI executive-summary provider fallback chain.

No real network/API calls are made: AsyncOpenAI is replaced with a fake
client factory that plays back a scripted sequence of successes/failures.
"""

import json
import stat as stat_module
from unittest.mock import AsyncMock, MagicMock, patch

from cyberlens.core import ai_summary
from cyberlens.core.models import Finding, PassedControl, ScanResult, Severity

_ENV_VARS = ("OPENROUTER_API_KEY", "OPENROUTER_API_KEY_1", "OPENROUTER_API_KEY_2", "VERCEL_AI_GATEWAY_API_KEY")


def _clear_all_keys(monkeypatch):
    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _sample_result() -> ScanResult:
    return ScanResult(
        target="https://example.invalid",
        scan_date="2026-01-01",
        findings=[
            Finding(id="f1", title="Missing CSP", severity=Severity.HIGH, description="d", scanner="headers")
        ],
    )


class _FakeMessage:
    def __init__(self, content):
        self.content = content


class _FakeChoice:
    def __init__(self, content):
        self.message = _FakeMessage(content)


class _FakeResponse:
    def __init__(self, content):
        self.choices = [_FakeChoice(content)]


def _client_factory(behaviors):
    """Each call to .create() consumes the next scripted behavior: a string
    means success with that text, an Exception instance means raise it."""
    state = {"i": 0}

    def factory(*args, **kwargs):
        client = MagicMock()
        client.close = AsyncMock()

        async def create(*a, **kw):
            behavior = behaviors[state["i"]]
            state["i"] += 1
            if isinstance(behavior, Exception):
                raise behavior
            return _FakeResponse(behavior)

        client.chat.completions.create = create
        return client

    return factory


async def test_no_keys_configured_returns_none(monkeypatch):
    _clear_all_keys(monkeypatch)

    summary, error = await ai_summary.generate_executive_summary(_sample_result())

    assert summary is None
    assert "no AI provider configured" in error


async def test_first_attempt_succeeds(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")

    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory(["Great summary."])):
        summary, provider = await ai_summary.generate_executive_summary(_sample_result())

    assert summary == "Great summary."
    assert "poolside/laguna-s-2.1:free" in provider


async def test_falls_back_to_next_model_on_error(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")

    behaviors = [RuntimeError("rate limited"), "Second model worked."]
    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory(behaviors)):
        summary, provider = await ai_summary.generate_executive_summary(_sample_result())

    assert summary == "Second model worked."
    assert "poolside/laguna-xs-2.1:free" in provider


async def test_falls_back_to_second_key_after_first_exhausted(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")
    monkeypatch.setenv("OPENROUTER_API_KEY_2", "key2")

    behaviors = [RuntimeError("e")] * 3 + ["Key 2 worked."]
    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory(behaviors)):
        summary, provider = await ai_summary.generate_executive_summary(_sample_result())

    assert summary == "Key 2 worked."


async def test_falls_back_to_vercel_after_openrouter_exhausted(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")
    monkeypatch.setenv("VERCEL_AI_GATEWAY_API_KEY", "vkey")

    behaviors = [RuntimeError("e")] * 3 + ["Vercel worked."]
    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory(behaviors)):
        summary, provider = await ai_summary.generate_executive_summary(_sample_result())

    assert summary == "Vercel worked."
    assert "Vercel AI Gateway" in provider


async def test_all_attempts_fail_returns_last_error(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")

    behaviors = [RuntimeError("boom")] * 3
    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory(behaviors)):
        summary, error = await ai_summary.generate_executive_summary(_sample_result())

    assert summary is None
    assert "boom" in error


async def test_empty_response_treated_as_failure_and_falls_back(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")

    behaviors = ["   ", "Real content."]
    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory(behaviors)):
        summary, provider = await ai_summary.generate_executive_summary(_sample_result())

    assert summary == "Real content."


def test_duplicate_keys_across_env_vars_not_tried_twice(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY", "same-key")
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "same-key")

    attempts = ai_summary._build_attempts()

    keys_used = {key for _, key, _, _ in attempts}
    assert keys_used == {"same-key"}
    assert len(attempts) == 3  # one entry per model, not duplicated per env var


def test_config_file_is_a_fixed_path_under_home():
    assert ai_summary.CONFIG_FILE == ai_summary.Path.home() / ".cyberlens" / "config.env"


def test_set_key_creates_file_with_restrictive_permissions(monkeypatch, tmp_path):
    config_file = tmp_path / ".cyberlens" / "config.env"
    monkeypatch.setattr(ai_summary, "CONFIG_FILE", config_file)

    path = ai_summary.set_key("OPENROUTER_API_KEY", "sk-test-123")

    assert path == config_file
    assert config_file.read_text() == "OPENROUTER_API_KEY=sk-test-123\n"
    assert stat_module.S_IMODE(config_file.stat().st_mode) == stat_module.S_IRUSR | stat_module.S_IWUSR


def test_set_key_updates_existing_key_in_place_preserving_others(monkeypatch, tmp_path):
    config_file = tmp_path / ".cyberlens" / "config.env"
    config_file.parent.mkdir(parents=True)
    config_file.write_text("OPENROUTER_API_KEY=old-key\nVERCEL_AI_GATEWAY_API_KEY=vkey\n")
    monkeypatch.setattr(ai_summary, "CONFIG_FILE", config_file)

    ai_summary.set_key("OPENROUTER_API_KEY", "new-key")

    lines = config_file.read_text().splitlines()
    assert "OPENROUTER_API_KEY=new-key" in lines
    assert "VERCEL_AI_GATEWAY_API_KEY=vkey" in lines
    assert len(lines) == 2


def test_set_key_appends_when_key_not_already_present(monkeypatch, tmp_path):
    config_file = tmp_path / ".cyberlens" / "config.env"
    config_file.parent.mkdir(parents=True)
    config_file.write_text("OPENROUTER_API_KEY=existing\n")
    monkeypatch.setattr(ai_summary, "CONFIG_FILE", config_file)

    ai_summary.set_key("VERCEL_AI_GATEWAY_API_KEY", "vkey")

    lines = config_file.read_text().splitlines()
    assert "OPENROUTER_API_KEY=existing" in lines
    assert "VERCEL_AI_GATEWAY_API_KEY=vkey" in lines


def test_providers_map_to_documented_env_vars():
    assert ai_summary.PROVIDERS["openrouter"][0] == "OPENROUTER_API_KEY"
    assert ai_summary.PROVIDERS["vercel"][0] == "VERCEL_AI_GATEWAY_API_KEY"


def test_key_from_fixed_config_file_is_picked_up(monkeypatch, tmp_path):
    _clear_all_keys(monkeypatch)
    config_file = tmp_path / "config.env"
    config_file.write_text("OPENROUTER_API_KEY=from-config-file\n")

    ai_summary.load_dotenv(config_file)

    attempts = ai_summary._build_attempts()
    keys_used = {key for _, key, _, _ in attempts}
    assert keys_used == {"from-config-file"}


def test_real_env_var_takes_precedence_over_config_file(monkeypatch, tmp_path):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY", "from-real-env")
    config_file = tmp_path / "config.env"
    config_file.write_text("OPENROUTER_API_KEY=from-config-file\n")

    ai_summary.load_dotenv(config_file)  # load_dotenv never overrides a set env var

    attempts = ai_summary._build_attempts()
    keys_used = {key for _, key, _, _ in attempts}
    assert keys_used == {"from-real-env"}


def test_build_prompt_includes_target_and_top_findings():
    prompt = ai_summary.build_prompt(_sample_result())

    assert "example.invalid" in prompt
    assert "Missing CSP" in prompt
    assert "HIGH=1" in prompt


def test_build_prompt_defaults_to_english_instruction():
    prompt = ai_summary.build_prompt(_sample_result())
    assert "Write the summary in English." in prompt


def test_build_prompt_french_instruction():
    prompt = ai_summary.build_prompt(_sample_result(), language="fr")
    assert "Write the summary in French" in prompt


async def test_generate_executive_summary_passes_language_to_prompt(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")

    captured_prompts = []

    def factory(*args, **kwargs):
        client = MagicMock()
        client.close = AsyncMock()

        async def create(*a, **kw):
            captured_prompts.append(kw["messages"][0]["content"])
            return _FakeResponse("Résumé en français.")

        client.chat.completions.create = create
        return client

    with patch.object(ai_summary, "AsyncOpenAI", side_effect=factory):
        summary, _ = await ai_summary.generate_executive_summary(_sample_result(), language="fr")

    assert summary == "Résumé en français."
    assert "Write the summary in French" in captured_prompts[0]


def _findings_result() -> ScanResult:
    return ScanResult(
        target="https://example.invalid",
        scan_date="2026-01-01",
        findings=[
            Finding(
                id="f1",
                title="Missing CSP",
                severity=Severity.HIGH,
                description="No Content-Security-Policy header is set.",
                impact="Increases XSS exploitability.",
                remediation="Add a CSP header.",
                evidence="GET https://example.invalid — no CSP header.",
                scanner="headers",
            )
        ],
        passed_controls=[PassedControl(label="TLS protocol", detail="TLSv1.3.", scanner="tls")],
    )


async def test_translate_findings_noop_for_default_language(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")
    result = _findings_result()

    translated, reason = await ai_summary.translate_findings(result, language="en")

    assert translated is False
    assert "default language" in reason


async def test_translate_findings_no_provider_configured(monkeypatch):
    _clear_all_keys(monkeypatch)
    result = _findings_result()

    translated, reason = await ai_summary.translate_findings(result, language="fr")

    assert translated is False
    assert "no AI provider configured" in reason


async def test_translate_findings_applies_translations_in_place(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")
    result = _findings_result()

    # 4 finding fields (title, description, impact, remediation) + 2 control fields
    # (label, detail) = 6 items, in the order _collect_translatable_items produces them.
    fr_values = [
        "CSP Manquant",
        "Aucun en-tête Content-Security-Policy n'est défini.",
        "Augmente le risque d'exploitation XSS.",
        "Ajouter un en-tête CSP.",
        "Protocole TLS",
        "TLSv1.3.",
    ]
    with patch.object(
        ai_summary, "AsyncOpenAI", side_effect=_client_factory([json.dumps(fr_values)])
    ):
        translated, provider = await ai_summary.translate_findings(result, language="fr")

    assert translated is True
    assert result.findings[0].title == "CSP Manquant"
    assert result.findings[0].description == "Aucun en-tête Content-Security-Policy n'est défini."
    assert result.findings[0].impact == "Augmente le risque d'exploitation XSS."
    assert result.findings[0].remediation == "Ajouter un en-tête CSP."
    assert result.passed_controls[0].label == "Protocole TLS"
    assert result.passed_controls[0].detail == "TLSv1.3."
    # Evidence must never be translated — it's raw technical data.
    assert result.findings[0].evidence == "GET https://example.invalid — no CSP header."


async def test_translate_findings_strips_markdown_code_fence(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")
    result = _findings_result()

    fr_values = ["t", "d", "i", "r", "l", "de"]
    fenced = f"```json\n{json.dumps(fr_values)}\n```"
    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory([fenced])):
        translated, _ = await ai_summary.translate_findings(result, language="fr")

    assert translated is True
    assert result.findings[0].title == "t"


async def test_translate_findings_falls_back_on_mismatched_length(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")
    result = _findings_result()
    original_title = result.findings[0].title

    behaviors = [json.dumps(["only one item"]), json.dumps(["t", "d", "i", "r", "l", "de"])]
    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory(behaviors)):
        translated, provider = await ai_summary.translate_findings(result, language="fr")

    assert translated is True
    assert result.findings[0].title == "t"
    assert original_title != "t"


async def test_translate_findings_all_attempts_fail_leaves_text_untouched(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")
    result = _findings_result()
    original_title = result.findings[0].title

    behaviors = [RuntimeError("boom")] * 3
    with patch.object(ai_summary, "AsyncOpenAI", side_effect=_client_factory(behaviors)):
        translated, reason = await ai_summary.translate_findings(result, language="fr")

    assert translated is False
    assert result.findings[0].title == original_title


async def test_translate_findings_nothing_to_translate(monkeypatch):
    _clear_all_keys(monkeypatch)
    monkeypatch.setenv("OPENROUTER_API_KEY_1", "key1")
    result = ScanResult(target="https://example.invalid", scan_date="2026-01-01")

    translated, reason = await ai_summary.translate_findings(result, language="fr")

    assert translated is False
    assert reason == "nothing to translate"
