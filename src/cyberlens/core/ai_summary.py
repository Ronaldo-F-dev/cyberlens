"""AI-generated executive summary for the report, with a provider/model
fallback chain.

Free-tier LLM endpoints are rate-limited and occasionally unavailable, so
this tries several (key, model) combinations in order before giving up —
the caller (cli.py) falls back to the report template's existing static
summary paragraph if every attempt fails, so a flaky provider never
blocks a scan.

API keys are read from environment variables — never hardcode a key
anywhere in this codebase. `OPENROUTER_API_KEY` is the intended long-term
path once end users bring their own key; `OPENROUTER_API_KEY_1`/`_2` and
`VERCEL_AI_GATEWAY_API_KEY` are additional fallback keys/services tried
after it.

Two ways to set them, both loaded via `load_dotenv` (which never
overrides a variable already set in the real environment):
- A `.env` file in the current directory — convenient for local
  development, but "current directory" is meaningless for a globally
  installed CLI invoked from anywhere.
- `~/.cyberlens/config.env` — a fixed, tool-imposed path (see
  `CONFIG_FILE` below) so end users have exactly one place to put keys
  regardless of which directory they run `cyberlens scan` from, or which
  packaging format (deb/exe/dmg/snap/pip) they installed it with.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from dotenv import load_dotenv
from openai import APIError, AsyncOpenAI

from cyberlens.core.i18n import DEFAULT_LANGUAGE
from cyberlens.core.models import Finding, PassedControl, ScanResult

CONFIG_FILE = Path.home() / ".cyberlens" / "config.env"

# Provider slug -> (env var name, human-readable label) - the source of
# truth for `cyberlens configure` (cli.py) as well as for anyone reading
# this module to see what's actually supported.
PROVIDERS: dict[str, tuple[str, str]] = {
    "openrouter": ("OPENROUTER_API_KEY", "OpenRouter (primary key)"),
    "openrouter-2": ("OPENROUTER_API_KEY_1", "OpenRouter (fallback key 1)"),
    "openrouter-3": ("OPENROUTER_API_KEY_2", "OpenRouter (fallback key 2)"),
    "vercel": ("VERCEL_AI_GATEWAY_API_KEY", "Vercel AI Gateway"),
}

load_dotenv()
load_dotenv(CONFIG_FILE)


def set_key(env_var: str, value: str) -> Path:
    """Create/update `CONFIG_FILE`, setting `env_var=value` - preserving
    every other line already in the file, updating in place if `env_var`
    is already set rather than appending a duplicate.

    Restricts the file (and its parent directory) to owner-only access
    (chmod 600/700) since it holds secrets, same as e.g. `~/.ssh`.
    """
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)

    lines = CONFIG_FILE.read_text().splitlines() if CONFIG_FILE.exists() else []
    prefix = f"{env_var}="
    for i, line in enumerate(lines):
        if line.startswith(prefix):
            lines[i] = f"{env_var}={value}"
            break
    else:
        lines.append(f"{env_var}={value}")

    CONFIG_FILE.write_text("\n".join(lines) + "\n")
    CONFIG_FILE.chmod(stat.S_IRUSR | stat.S_IWUSR)
    CONFIG_FILE.parent.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    return CONFIG_FILE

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

_TRANSLATION_MAX_TOKENS = 4000
_TRANSLATION_LANGUAGE_NAMES = {"fr": "French (Français)"}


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
        return None, "no AI provider configured (set OPENROUTER_API_KEY, or add it to ~/.cyberlens/config.env — see README)"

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


_TRANSLATABLE_FINDING_FIELDS = ("title", "description", "impact", "remediation")
_TRANSLATABLE_CONTROL_FIELDS = ("label", "detail")


def _collect_translatable_items(result: ScanResult) -> list[tuple[Finding | PassedControl, str, str]]:
    """Returns (object, field_name, original_text) for every translatable string.

    Deliberately excludes `evidence`/`affected_endpoint`/`cvss_vector`/`cwe`: those are
    raw technical data (HTTP requests/responses, header names, URLs, identifiers) that
    must stay verbatim, not natural-language prose to translate.
    """
    items: list[tuple[Finding | PassedControl, str, str]] = []
    for finding in result.findings:
        for field_name in _TRANSLATABLE_FINDING_FIELDS:
            value = getattr(finding, field_name)
            if value:
                items.append((finding, field_name, value))
    for control in result.passed_controls:
        for field_name in _TRANSLATABLE_CONTROL_FIELDS:
            value = getattr(control, field_name)
            if value:
                items.append((control, field_name, value))
    return items


def _build_translation_prompt(items: list[tuple[Finding | PassedControl, str, str]], language: str) -> str:
    language_name = _TRANSLATION_LANGUAGE_NAMES.get(language, language)
    numbered = "\n".join(f"{i}. {text}" for i, (_obj, _field, text) in enumerate(items))
    return (
        f"Translate each of the following {len(items)} numbered strings from a security "
        f"scan report into {language_name}. These are penetration-test finding "
        "titles/descriptions/impacts/remediations. Preserve technical terms verbatim "
        "(HTTP header names, CVE/CWE identifiers, URLs, code, file paths, protocol/cipher "
        "names) — translate only the surrounding natural language. Keep each translation "
        "as a single string with no added commentary.\n\n"
        "Respond with ONLY a JSON array of exactly "
        f"{len(items)} strings, in the same order, no markdown code fences, no keys, no "
        "explanation — just the raw JSON array.\n\n"
        f"{numbered}"
    )


def _parse_translation_response(text: str, expected_count: int) -> list[str] | None:
    stripped = text.strip()
    fenced = re.match(r"^```(?:json)?\s*(.*?)\s*```$", stripped, re.DOTALL)
    if fenced:
        stripped = fenced.group(1)
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, list) or len(parsed) != expected_count:
        return None
    if not all(isinstance(item, str) for item in parsed):
        return None
    return parsed


def _apply_translations(
    items: list[tuple[Finding | PassedControl, str, str]], translated: list[str]
) -> None:
    for (obj, field_name, _original), new_text in zip(items, translated):
        setattr(obj, field_name, new_text)


async def translate_findings(
    result: ScanResult, language: str = DEFAULT_LANGUAGE
) -> tuple[bool, str | None]:
    """Translate every finding's title/description/impact/remediation and every passed
    control's label/detail into `language`, in place — one batched LLM call using the
    same provider/model fallback chain as `generate_executive_summary`.

    `evidence`/`affected_endpoint`/`cvss_vector`/`cwe` are never touched: they're raw
    technical data, not prose. A no-op for the default language. On failure (no provider
    configured, every attempt errors, or the model doesn't return a parseable same-length
    JSON array), the original English text is left untouched — a scan never fails because
    translation is unavailable.

    Returns (True, provider_label) on success, (False, reason) otherwise.
    """
    if language == DEFAULT_LANGUAGE:
        return False, "translation not needed for the default language"

    items = _collect_translatable_items(result)
    if not items:
        return False, "nothing to translate"

    attempts = _build_attempts()
    if not attempts:
        return False, "no AI provider configured (set OPENROUTER_API_KEY, or add it to ~/.cyberlens/config.env — see README)"

    prompt = _build_translation_prompt(items, language)
    last_error = "no attempts made"

    for provider_label, api_key, base_url, model in attempts:
        client = AsyncOpenAI(api_key=api_key, base_url=base_url, timeout=_TIMEOUT_SECONDS)
        try:
            response = await client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=_TRANSLATION_MAX_TOKENS,
            )
            text = response.choices[0].message.content
            translated = _parse_translation_response(text, len(items)) if text else None
            if translated is None:
                last_error = (
                    f"{provider_label} ({model}): unparseable or mismatched translation response"
                )
                continue
            _apply_translations(items, translated)
            return True, f"{provider_label} ({model})"
        except APIError as exc:
            last_error = f"{provider_label} ({model}): {exc}"
            continue
        except Exception as exc:  # defensive: an unexpected client error must not abort the scan
            last_error = f"{provider_label} ({model}): {exc!r}"
            continue
        finally:
            await client.close()

    return False, last_error
