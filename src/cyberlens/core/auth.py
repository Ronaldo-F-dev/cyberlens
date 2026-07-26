"""Authenticated-session bootstrap: logs in once via a real browser, then
propagates the resulting session onto `ctx.client`/`ctx.auth_cookies` so
every subsequent scanner sees the target as a logged-in user instead of an
anonymous visitor.

Only runs when the caller (core/engine.py) was given credentials — entirely
opt-in, since it requires a real account on the target that the person
running the scan controls (see cli.py's --auth-username/CYBERLENS_AUTH_PASSWORD
handling for how those are supplied without the password ending up in shell
history).

Deliberately narrow like account_creation.py: exactly one login attempt
against exactly one discovered candidate login form, driven by the browser
(fill fields, click submit, observe the result) rather than a raw HTTP POST
— the same reasons apply here (JS-driven forms with no <form> tag or no
`name` attributes, a submit event intercepted by JS rather than a native
POST — see crawler.py's module docstring).

Propagates the session two ways, covering both common SPA auth patterns:
- Cookies (session-based auth): applied directly to `ctx.client.cookies`
  and stored on `ctx.auth_cookies` for any scanner that opens its own
  browser context to apply via `core.browsers.apply_session`.
- A bearer token (JWT-in-header auth): if a token-shaped value turns up in
  localStorage after login, set as `ctx.client.headers["Authorization"]`.
  Browser-based scanners get this "for free" too, since it's the same
  localStorage the authenticated browser context already has after
  inheriting the cookies (most SPAs re-derive the token from a
  post-login API response, not from cookies alone — but a scanner that
  reuses the session cookie to reach an authenticated page will trigger
  that same derivation itself).
"""

from __future__ import annotations

from playwright.async_api import async_playwright

from cyberlens.core.form_interaction import field_selector, find_submit_control, looks_successful
from cyberlens.core.patterns import SENSITIVE_STORAGE_KEY_MARKERS
from cyberlens.scanners.base import ScanContext

_NAV_TIMEOUT_MS = 25_000
_ACTION_TIMEOUT_MS = 3_000
_SUBMIT_SETTLE_TIMEOUT_MS = 5_000
_MIN_TOKEN_LENGTH = 20

_LOGIN_URL_MARKERS = (
    "login", "signin", "sign-in", "sign_in", "connexion", "se-connecter", "se_connecter",
)
_ERROR_MARKERS = (
    "invalid", "incorrect", "wrong password", "wrong email", "error", "erreur",
    "identifiants incorrects", "mot de passe incorrect", "échec", "failed", "unauthorized",
)
_SUCCESS_MARKERS = (
    "welcome", "bienvenue", "logout", "déconnexion", "log out", "se déconnecter",
    "my account", "mon compte", "dashboard", "tableau de bord", "profil",
)


def looks_like_login_form(form) -> bool:
    """A login form: URL keyword match, or exactly a password field with no
    confirm-password field (distinguishing it from a registration form,
    which needs both password AND confirm_password — see account_creation.py)."""
    haystack = f"{form.page_url} {form.action}".lower()
    if any(marker in haystack for marker in _LOGIN_URL_MARKERS):
        return True

    field_names = {f.name.lower() for f in form.fields}
    field_types = {f.type.lower() for f in form.fields}
    has_password = "password" in field_types or any("pass" in name for name in field_names)
    has_confirm_password = any(
        "confirm" in name or "repeat" in name or name.endswith(("password2", "pwd2"))
        for name in field_names
    )
    return has_password and not has_confirm_password


async def attempt_login(ctx: ScanContext, username: str, password: str) -> tuple[bool, str]:
    """Find a login-like form among `ctx.discovered_forms`, fill it in with
    `username`/`password` via a real browser, and click submit.

    On success, mutates `ctx` (auth_cookies, authenticated, client cookies/
    headers) and returns (True, detail). On failure — no candidate form, no
    browser available, wrong credentials, an unexpected error — returns
    (False, detail) and leaves `ctx` unauthenticated; never raises, so a
    login failure just means the rest of the scan continues as an anonymous
    visitor exactly as it did before this feature existed.
    """
    candidate = next((f for f in ctx.discovered_forms if looks_like_login_form(f)), None)
    if candidate is None:
        return False, "no login form found among the crawled pages"

    try:
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
            except Exception as exc:
                return False, f"no Playwright browser could be launched: {exc}"

            try:
                return await _perform_login(ctx, browser, candidate, username, password)
            finally:
                await browser.close()
    except Exception as exc:
        return False, f"login attempt raised an unexpected error: {exc!r}"


async def _perform_login(ctx: ScanContext, browser, candidate, username: str, password: str) -> tuple[bool, str]:
    context = await browser.new_context(ignore_https_errors=True)
    try:
        page = await context.new_page()
        await page.goto(candidate.page_url, timeout=_NAV_TIMEOUT_MS, wait_until="load")

        filled_any = False
        for field in candidate.fields:
            locator = page.locator(field_selector(field)).first
            try:
                if await locator.count() == 0:
                    continue
                value = password if field.type == "password" else username
                await locator.fill(value, timeout=_ACTION_TIMEOUT_MS)
                filled_any = True
            except Exception:
                continue

        if not filled_any:
            return False, (
                f"none of the {len(candidate.fields)} detected field(s) on "
                f"{candidate.page_url} could be filled in"
            )

        submit = await find_submit_control(page)
        if submit is None:
            return False, f"no submit-like button was found on {candidate.page_url}"

        captured_requests: list[tuple[str, str]] = []
        page.on(
            "request",
            lambda req: captured_requests.append((req.method, req.url))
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

        if not looks_successful(final_html, final_url, original_url, _ERROR_MARKERS, _SUCCESS_MARKERS):
            return False, f"login at {candidate.page_url} did not appear to succeed"

        # Correct the stored form's method/action with what actually got sent,
        # now that we know it — a static HTML guess (crawler.py's _guess_method,
        # or the HTML/HTTP GET default when a <form> has no method attribute at
        # all) is never as reliable as the real request a login attempt just
        # triggered. candidate is the same object still referenced inside
        # ctx.discovered_forms, so this corrects the report's own record of it,
        # not just a local copy.
        if captured_requests:
            real_method, real_url = captured_requests[0]
            candidate.method = real_method.lower()
            candidate.action = real_url

        cookies = await context.cookies()
        ctx.auth_cookies = cookies
        for cookie in cookies:
            try:
                ctx.client.cookies.set(
                    cookie["name"], cookie["value"], domain=cookie.get("domain") or ""
                )
            except Exception:
                continue

        # Captured whole, not just the one key that looks like a token: some
        # apps split auth state across several keys (access token, refresh
        # token, user profile), and replaying only the one we guessed right
        # would still leave a freshly-created browser context looking logged
        # out to app code that also checks for those other keys.
        storage = await _capture_local_storage(page)
        ctx.auth_local_storage = storage

        token = _find_bearer_token(storage)
        if token:
            ctx.client.headers["Authorization"] = f"Bearer {token}"

        ctx.authenticated = True
        return True, f"logged in as {username} via {candidate.page_url}"
    finally:
        await context.close()


async def _capture_local_storage(page) -> dict[str, str]:
    try:
        storage = await page.evaluate(
            "() => Object.fromEntries(Object.entries(window.localStorage))"
        )
    except Exception:
        return {}
    return {k: v for k, v in storage.items() if isinstance(v, str)}


def _find_bearer_token(storage: dict[str, str]) -> str | None:
    for key, value in storage.items():
        if len(value) < _MIN_TOKEN_LENGTH:
            continue
        if any(marker in key.lower() for marker in SENSITIVE_STORAGE_KEY_MARKERS):
            return value
    return None
