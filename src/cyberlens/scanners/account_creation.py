"""Account-creation abuse testing: uses a real (headless Chromium) browser to
fill in and submit exactly one discovered registration form the way a human
would, and flags whether it succeeded with no CAPTCHA/bot-protection
challenge.

Interacts via the browser (fill fields, click the submit control, observe
the resulting page/network requests) instead of crafting an httpx POST
request directly against the form's static `action` attribute. Two things
this tool has to deal with make that necessary: many modern registration
UIs are JS-driven with no <form> tag at all (see crawler.py's `inferred`
forms — their `action` is just a placeholder, not a real endpoint), and even
a page with a real <form> tag often has its submit event intercepted by JS
(preventDefault() + a fetch/XHR call) rather than letting the browser do a
native form POST. A raw HTTP POST to the static action would miss the real
submission target in either case; actually clicking the button doesn't.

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

import uuid

from playwright.async_api import async_playwright

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.patterns import mask
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_NAV_TIMEOUT_MS = 15_000
_ACTION_TIMEOUT_MS = 3_000
_SUBMIT_SETTLE_TIMEOUT_MS = 5_000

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
_SUBMIT_TEXT_MARKERS = (
    "s'inscrire", "sinscrire", "inscription", "s'enregistrer", "creer mon compte",
    "créer mon compte", "create account", "sign up", "signup", "register",
    "submit", "envoyer", "valider", "continue", "continuer",
)


class AccountCreationScanner(BaseScanner):
    name = "account_creation"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        # Not filtered by form.method: a static "get"/"post" HTML attribute is
        # frequently absent or simply wrong for JS-driven forms (a framework's
        # @submit.prevent handler decides the real HTTP method, not the <form>
        # tag) — and since this scanner drives the page by clicking the actual
        # submit control rather than building an HTTP request itself, the
        # static method never mattered to begin with.
        candidate = next(
            (f for f in ctx.discovered_forms if _looks_like_registration_form(f)),
            None,
        )

        if candidate is None:
            output.passed_controls.append(
                PassedControl(
                    label="No registration form discovered",
                    detail="No form matching signup/registration heuristics was found among "
                    "the crawled pages.",
                    scanner=self.name,
                )
            )
            return output

        if not ctx.active_forms:
            output.passed_controls.append(
                PassedControl(
                    label="Registration form found; account creation not tested",
                    detail=f"A candidate registration form was found at {candidate.page_url}, "
                    "but --active-forms was not enabled, so no account-creation attempt "
                    "was made.",
                    scanner=self.name,
                )
            )
            return output

        try:
            async with async_playwright() as pw:
                try:
                    browser = await pw.chromium.launch(headless=True)
                except Exception as exc:
                    output.passed_controls.append(
                        PassedControl(
                            label="Account creation attempt skipped (no browser available)",
                            detail=f"A candidate registration form was found at "
                            f"{candidate.page_url}, but no Playwright browser could be "
                            f"launched: {exc}",
                            scanner=self.name,
                        )
                    )
                    return output

                try:
                    finding, control = await self._attempt_registration(browser, candidate)
                finally:
                    await browser.close()
        except Exception as exc:
            output.passed_controls.append(
                PassedControl(
                    label="Account creation attempt failed",
                    detail=f"Interacting with {candidate.page_url} raised an unexpected "
                    f"error: {exc!r}",
                    scanner=self.name,
                )
            )
            return output

        if finding is not None:
            output.findings.append(finding)
        else:
            output.passed_controls.append(control)
        return output

    async def _attempt_registration(self, browser, candidate) -> tuple[Finding | None, PassedControl | None]:
        context = await browser.new_context(ignore_https_errors=True)
        try:
            page = await context.new_page()
            await page.goto(candidate.page_url, timeout=_NAV_TIMEOUT_MS, wait_until="load")

            if _has_captcha_markers(await page.content()):
                return None, PassedControl(
                    label="CAPTCHA protection present on registration form",
                    detail=f"The registration form at {candidate.page_url} includes a "
                    "CAPTCHA widget; no account-creation attempt was made (submitting to a "
                    "CAPTCHA-protected form would not succeed and risks tripping abuse "
                    "detection).",
                    scanner=self.name,
                )

            run_id = uuid.uuid4().hex[:10]
            filled_fields: dict[str, str] = {}
            for field in candidate.fields:
                selector = field.selector or f'[name="{field.name}"]'
                locator = page.locator(selector).first
                try:
                    if await locator.count() == 0:
                        continue
                    value = _synthetic_value(field.name, field.type, run_id)
                    if field.type in ("checkbox", "radio"):
                        await locator.check(timeout=_ACTION_TIMEOUT_MS)
                    else:
                        await locator.fill(value, timeout=_ACTION_TIMEOUT_MS)
                    filled_fields[field.name] = value
                except Exception:
                    continue

            if not filled_fields:
                return None, PassedControl(
                    label="Account creation attempt did not appear to succeed",
                    detail=f"None of the {len(candidate.fields)} detected field(s) on "
                    f"{candidate.page_url} could be filled in (selectors did not match the "
                    "rendered page).",
                    scanner=self.name,
                )

            submit = await _find_submit_control(page)
            if submit is None:
                return None, PassedControl(
                    label="Account creation attempt did not appear to succeed",
                    detail=f"No submit-like button was found on {candidate.page_url}.",
                    scanner=self.name,
                )

            captured_requests: list[str] = []
            page.on(
                "request",
                lambda req: captured_requests.append(f"{req.method} {req.url}")
                if req.method in ("POST", "PUT", "PATCH")
                else None,
            )

            original_url = page.url
            try:
                await submit.click(timeout=_ACTION_TIMEOUT_MS)
            except Exception:
                pass
            try:
                await page.wait_for_load_state("networkidle", timeout=_SUBMIT_SETTLE_TIMEOUT_MS)
            except Exception:
                pass

            final_html = await page.content()
            final_url = page.url
            request_note = f" Observed request(s): {', '.join(captured_requests[:3])}." if captured_requests else ""

            if not _looks_successful(final_html, final_url, original_url):
                return None, PassedControl(
                    label="Account creation attempt did not appear to succeed",
                    detail=f"Filled in and submitted the form at {candidate.page_url}; the "
                    f"result did not match success indicators.{request_note}",
                    scanner=self.name,
                )

            score = 5.3
            submitted_summary = ", ".join(
                f"{name}={mask(value) if 'password' in name.lower() else value}"
                for name, value in filled_fields.items()
            )
            return Finding(
                id="account-creation-no-bot-protection",
                title="Account Creation Succeeded Without CAPTCHA/Bot Protection "
                "(Needs Manual Verification)",
                severity=severity_from_score(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                cvss_score=score,
                cwe="CWE-799",
                description=f"Filling in and submitting the registration form at "
                f"{candidate.page_url} like a human would produced a result that looks like "
                "a successful account creation, with no CAPTCHA or other bot-protection "
                "challenge encountered beforehand.",
                evidence=f"Filled ({submitted_summary}) on {candidate.page_url}, clicked the "
                f"submit control -> landed on {final_url}.{request_note}",
                impact="Without a CAPTCHA or equivalent rate-limiting/anti-automation "
                "control, an attacker can script mass account creation — for spam, fake "
                "reviews/engagement, credential-stuffing infrastructure, or exhausting "
                "resources tied to each account (free trial abuse, storage quotas).",
                remediation="Add a CAPTCHA (or equivalent proof-of-work/behavioral check) "
                "and/or per-IP rate limiting to the registration endpoint. This finding is "
                "heuristic — manually verify a real account was actually created before "
                "prioritizing remediation.",
                affected_endpoint=candidate.page_url,
            ), None
        finally:
            await context.close()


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


def _matches_submit_keyword(text: str) -> bool:
    lowered = text.strip().lower()
    return any(marker in lowered for marker in _SUBMIT_TEXT_MARKERS)


async def _find_submit_control(page):
    """Locate the button/control most likely to submit the registration form.

    Tries, in order: an explicit submit-typed element; any button/clickable
    element whose visible text matches a submit-like keyword (in French or
    English); finally, the last button on the page as a last resort (many
    apps just say "Continue"/"Next" with no keyword we recognize).
    """
    for selector in ('button[type="submit"]', 'input[type="submit"]'):
        locator = page.locator(selector).first
        if await locator.count() > 0:
            return locator

    buttons = page.locator('button, input[type="button"], [role="button"]')
    count = await buttons.count()
    for i in range(count):
        candidate = buttons.nth(i)
        try:
            text = await candidate.inner_text()
        except Exception:
            text = ""
        if _matches_submit_keyword(text):
            return candidate

    if count > 0:
        return buttons.nth(count - 1)
    return None


def _looks_successful(final_html: str, final_url: str, original_url: str) -> bool:
    body = final_html.lower()
    if any(marker in body for marker in _ERROR_MARKERS):
        return False
    if final_url != original_url:
        return True
    return any(marker in body for marker in _SUCCESS_MARKERS)
