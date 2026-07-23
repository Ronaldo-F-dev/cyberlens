"""Tests for the AI executive-summary provider fallback chain.

No real network/API calls are made: AsyncOpenAI is replaced with a fake
client factory that plays back a scripted sequence of successes/failures.
"""

from unittest.mock import AsyncMock, MagicMock, patch

from cyberlens.core import ai_summary
from cyberlens.core.models import Finding, ScanResult, Severity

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
