"""Account-creation abuse testing: attempts to register exactly one real
account via a discovered signup form and flags whether it succeeded with no
CAPTCHA/bot-protection challenge.

Scope is deliberately narrow. This does NOT log in afterward, does NOT
explore the authenticated application, and makes at most one registration
attempt against at most one candidate form — creating a real account on a
real target has real consequences (an actual account now exists; many
ToS explicitly prohibit automated signups even when the site owner
authorized this scan), so this stays a single, minimal-footprint probe
rather than a login-and-crawl feature. Gated behind `ctx.active_forms`
exactly like every other scanner that submits POST forms in this tool.

The submitted email always uses the `example.com` domain, reserved by
RFC 2606 for documentation/testing and guaranteed to never deliver mail to
a real inbox.
"""

from __future__ import annotations

import re
import uuid

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.patterns import mask
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_REGISTRATION_URL_MARKERS = (
    "register", "signup", "sign-up", "sign_up", "create-account", "create_account",
    "createaccount", "join", "inscription", "s-inscrire", "onboarding",
)
_CAPTCHA_MARKERS = (
    "g-recaptcha", "grecaptcha", "recaptcha", "h-captcha", "hcaptcha",
    "cf-turnstile", "turnstile", "captcha",
)
_ERROR_MARKERS = (
    "already exists", "already registered", "already taken", "already in use",
    "invalid email", "invalid password", "error", "erreur", "déjà utilisé",
    "déjà inscrit", "required", "requis",
)
_SUCCESS_MARKERS = (
    "welcome", "bienvenue", "account created", "compte créé", "verify your email",
    "vérifiez votre e-mail", "check your inbox", "confirmez votre inscription",
    "registration successful", "inscription réussie",
)


class AccountCreationScanner(BaseScanner):
    name = "account_creation"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        candidate = next(
            (f for f in ctx.discovered_forms if f.method == "post" and _looks_like_registration_form(f)),
            None,
        )

        if candidate is None:
            output.passed_controls.append(
                PassedControl(
                    label="No registration form discovered",
                    detail="No POST form matching signup/registration heuristics was found "
                    "among the crawled pages.",
                    scanner=self.name,
                )
            )
            return output

        if not ctx.active_forms:
            output.passed_controls.append(
                PassedControl(
                    label="Registration form found; account creation not tested",
                    detail=f"A candidate registration form was found at {candidate.action}, "
                    "but --active-forms was not enabled, so no account-creation attempt "
                    "was made.",
                    scanner=self.name,
                )
            )
            return output

        try:
            page_response = await ctx.client.get(candidate.page_url)
        except httpx.HTTPError:
            page_response = None

        if page_response is not None and _has_captcha_markers(page_response.text):
            output.passed_controls.append(
                PassedControl(
                    label="CAPTCHA protection present on registration form",
                    detail=f"The registration form at {candidate.page_url} includes a CAPTCHA "
                    "widget; no account-creation attempt was made (submitting to a CAPTCHA-"
                    "protected form would not succeed and risks tripping abuse detection).",
                    scanner=self.name,
                )
            )
            return output

        run_id = uuid.uuid4().hex[:10]
        submitted_fields = {
            field.name: _synthetic_value(field.name, field.type, run_id) for field in candidate.fields
        }

        try:
            response = await ctx.client.post(candidate.action, data=submitted_fields)
        except httpx.HTTPError:
            output.passed_controls.append(
                PassedControl(
                    label="Account creation attempt failed to connect",
                    detail=f"POST {candidate.action} could not be completed.",
                    scanner=self.name,
                )
            )
            return output

        if not _looks_successful(response):
            output.passed_controls.append(
                PassedControl(
                    label="Account creation attempt did not appear to succeed",
                    detail=f"POST {candidate.action} with synthetic registration data -> "
                    f"HTTP {response.status_code}; response did not match success indicators.",
                    scanner=self.name,
                )
            )
            return output

        score = 5.3
        submitted_summary = ", ".join(
            f"{name}={mask(value) if 'password' in name.lower() else value}"
            for name, value in submitted_fields.items()
        )
        output.findings.append(
            Finding(
                id="account-creation-no-bot-protection",
                title="Account Creation Succeeded Without CAPTCHA/Bot Protection "
                "(Needs Manual Verification)",
                severity=severity_from_score(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                cvss_score=score,
                cwe="CWE-799",
                description=f"Submitting synthetic registration data to {candidate.action} "
                "produced a response that looks like a successful account creation, with no "
                "CAPTCHA or other bot-protection challenge encountered beforehand.",
                evidence=f"POST {candidate.action} with fields ({submitted_summary}) -> "
                f"HTTP {response.status_code}, response matched a success indicator.",
                impact="Without a CAPTCHA or equivalent rate-limiting/anti-automation "
                "control, an attacker can script mass account creation — for spam, fake "
                "reviews/engagement, credential-stuffing infrastructure, or exhausting "
                "resources tied to each account (free trial abuse, storage quotas).",
                remediation="Add a CAPTCHA (or equivalent proof-of-work/behavioral check) "
                "and/or per-IP rate limiting to the registration endpoint. This finding is "
                "heuristic — manually verify a real account was actually created before "
                "prioritizing remediation.",
                affected_endpoint=candidate.action,
            )
        )

        return output


def _looks_like_registration_form(form) -> bool:
    haystack = f"{form.page_url} {form.action}".lower()
    if any(marker in haystack for marker in _REGISTRATION_URL_MARKERS):
        return True

    field_names = {f.name.lower() for f in form.fields}
    field_types = {f.type.lower() for f in form.fields}
    has_password = "password" in field_types or any("pass" in name for name in field_names)
    has_confirm_password = any(
        "confirm" in name or "repeat" in name or name.endswith(("password2", "pwd2"))
        for name in field_names
    )
    return has_password and has_confirm_password


def _has_captcha_markers(html: str) -> bool:
    lowered = html.lower()
    return any(marker in lowered for marker in _CAPTCHA_MARKERS)


def _synthetic_value(name: str, field_type: str, run_id: str) -> str:
    lowered_name = name.lower()
    lowered_type = field_type.lower()

    if lowered_type == "email" or "email" in lowered_name or "e-mail" in lowered_name:
        return f"cyberlens-test-{run_id}@example.com"
    if lowered_type == "password" or "pass" in lowered_name:
        return "CyberLens-Test-9f3a!"
    if lowered_type in ("checkbox", "radio"):
        return "on"
    if "phone" in lowered_name or "tel" in lowered_name:
        return "0000000000"
    if "user" in lowered_name and "pass" not in lowered_name:
        return f"cyberlens_test_{run_id}"
    if "name" in lowered_name:
        return "CyberLens Test User"
    return "test"


def _looks_successful(response: httpx.Response) -> bool:
    if response.status_code >= 500:
        return False

    body = response.text.lower()
    if any(marker in body for marker in _ERROR_MARKERS):
        return False

    if response.status_code in (301, 302, 303, 307, 308):
        return True

    if response.status_code in (200, 201) and any(marker in body for marker in _SUCCESS_MARKERS):
        return True

    return False
