"""Shared browser-interaction helpers: locating a form's submit control and
filling in its fields by whatever selector the field was discovered with.

Used by both `account_creation.py` (fills+submits a registration form) and
`core/auth.py` (fills+submits a login form) — the same "find the button,
fill the fields, click" mechanics apply to either.
"""

from __future__ import annotations

_SUBMIT_TEXT_MARKERS = (
    "s'inscrire", "sinscrire", "inscription", "s'enregistrer", "creer mon compte",
    "créer mon compte", "create account", "sign up", "signup", "register",
    "se connecter", "connexion", "log in", "login", "sign in", "signin",
    "submit", "envoyer", "valider", "continue", "continuer",
)


def matches_submit_keyword(text: str) -> bool:
    lowered = text.strip().lower()
    return any(marker in lowered for marker in _SUBMIT_TEXT_MARKERS)


async def find_submit_control(page):
    """Locate the button/control most likely to submit the current form.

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
        if matches_submit_keyword(text):
            return candidate

    if count > 0:
        return buttons.nth(count - 1)
    return None


def field_selector(field) -> str:
    """Return the CSS selector to locate `field` (a FormField) in the page."""
    return field.selector or f'[name="{field.name}"]'


def looks_successful(
    final_html: str,
    final_url: str,
    original_url: str,
    error_markers: tuple[str, ...],
    success_markers: tuple[str, ...],
) -> bool:
    """Heuristic shared by account_creation/auth: did submitting a form
    succeed? An error marker anywhere in the result rules it out outright
    (conservative — better to under-report a "success" that didn't actually
    happen than over-claim one). Otherwise, either navigating away from the
    original page or a success marker in the resulting content counts."""
    body = final_html.lower()
    if any(marker in body for marker in error_markers):
        return False
    if final_url != original_url:
        return True
    return any(marker in body for marker in success_markers)
