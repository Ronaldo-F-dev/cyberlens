"""AI-generated executive summary for the report, with a provider/model
fallback chain.

Free-tier LLM endpoints are rate-limited and occasionally unavailable, so
this tries several (key, model) combinations in order before giving up —
the caller (cli.py) falls back to the report template's existing static
summary paragraph if every attempt fails, so a flaky provider never
blocks a scan.

API keys are read from environment variables only (see README) — never
hardcode a key anywhere in this codebase. `OPENROUTER_API_KEY` is the
intended long-term path once end users bring their own key;
`OPENROUTER_API_KEY_1`/`_2` and `VERCEL_AI_GATEWAY_API_KEY` are additional
fallback keys/services tried after it.
"""

from __future__ import annotations

import os

from dotenv import load_dotenv
from openai import APIError, AsyncOpenAI

from cyberlens.core.i18n import DEFAULT_LANGUAGE
from cyberlens.core.models import ScanResult

load_dotenv()

_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
_VERCEL_BASE_URL = "https://ai-gateway.vercel.sh/v1"

_OPENROUTER_MODELS = (
    "poolside/laguna-s-2.1:free",
    "poolside/laguna-xs-2.1:free",
    "openai/gpt-oss-20b:free",
)
_VERCEL_MODELS = ("poolside/laguna-s-2.1-free",)

_MAX_TOKENS = 500
_TIMEOUT_SECONDS = 20.0
_MAX_FINDINGS_IN_PROMPT = 10

_LANGUAGE_INSTRUCTIONS = {
    "en": "Write the summary in English.",
    "fr": "Write the summary in French (Français).",
}


def _build_attempts() -> list[tuple[str, str, str, str]]:
    """Return (provider_label, api_key, base_url, model) attempts in order."""
    attempts: list[tuple[str, str, str, str]] = []

    seen_keys: set[str] = set()
    openrouter_keys = []
    for env_var in ("OPENROUTER_API_KEY", "OPENROUTER_API_KEY_1", "OPENROUTER_API_KEY_2"):
        key = os.environ.get(env_var)
        if key and key not in seen_keys:
            seen_keys.add(key)
            openrouter_keys.append(key)

    for key in openrouter_keys:
        for model in _OPENROUTER_MODELS:
            attempts.append(("OpenRouter", key, _OPENROUTER_BASE_URL, model))

    vercel_key = os.environ.get("VERCEL_AI_GATEWAY_API_KEY")
    if vercel_key:
        for model in _VERCEL_MODELS:
            attempts.append(("Vercel AI Gateway", vercel_key, _VERCEL_BASE_URL, model))

    return attempts


def build_prompt(result: ScanResult, language: str = DEFAULT_LANGUAGE) -> str:
    counts = result.severity_counts
    top_findings = (
        "\n".join(f"- [{f.severity.value}] {f.title}" for f in result.findings_sorted[:_MAX_FINDINGS_IN_PROMPT])
        or "(none)"
    )
    language_instruction = _LANGUAGE_INSTRUCTIONS.get(language, _LANGUAGE_INSTRUCTIONS[DEFAULT_LANGUAGE])

    return (
        "You are a senior application security consultant writing the executive summary "
        "section of a professional penetration test report. Write 150-250 words in plain "
        "language, in flowing paragraphs (no markdown headers or bullet lists), for an "
        "audience of engineering managers who are not security specialists. Do not invent "
        f"findings beyond what is listed below. {language_instruction}\n\n"
        f"Target: {result.target}\n"
        f"Scan date: {result.scan_date}\n"
        f"Findings by severity: CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, "
        f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}, INFO={counts['INFO']}\n"
        f"Passed controls: {len(result.passed_controls)}\n"
        f"Top findings (most severe first):\n{top_findings}\n\n"
        "Summarize the overall security posture, name the highest-priority issues, and end "
        "with a one-sentence recommendation on what to fix first."
    )


async def generate_executive_summary(
    result: ScanResult, language: str = DEFAULT_LANGUAGE
) -> tuple[str | None, str | None]:
    """Try each configured (key, model) combination in order.

    Returns (summary_text, provider_label) on success, or (None, error_detail)
    if every attempt failed (or none were configured).
    """
    attempts = _build_attempts()
    if not attempts:
        return None, "no AI provider configured (set OPENROUTER_API_KEY — see README)"

    prompt = build_prompt(result, language=language)
    last_error = "no attempts made"

    for provider_label, api_key, base_url, model in attempts:
        client = AsyncOpenAI(api_key=api_key, base_url=base_url, timeout=_TIMEOUT_SECONDS)
        try:
            response = await client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=_MAX_TOKENS,
            )
            text = response.choices[0].message.content
            if text and text.strip():
                return text.strip(), f"{provider_label} ({model})"
            last_error = f"{provider_label} ({model}): empty response"
        except APIError as exc:
            last_error = f"{provider_label} ({model}): {exc}"
            continue
        except Exception as exc:  # defensive: an unexpected client error must not abort the scan
            last_error = f"{provider_label} ({model}): {exc!r}"
            continue
        finally:
            await client.close()

    return None, last_error
