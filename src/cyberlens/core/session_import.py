"""Import an already-authenticated browser session, as an alternative to
core/auth.py's automated form login.

core/auth.py only handles a plain username/password form submitted by a script — it
cannot get through single sign-on, multi-factor authentication, a CAPTCHA, or any
other login flow a script can't click through on its own. For those, log in once by
hand in a real, visible browser and save the resulting session as a Playwright
`storage_state` JSON file:

    playwright codegen --save-storage=session.json https://example.com

(a browser window opens; log in normally, then close the window — the Python code
`codegen` prints alongside it is irrelevant here, only the saved session file
matters), or equivalently, in a short one-off Playwright script:

    context = await browser.new_context()
    page = await context.new_page()
    await page.goto("https://example.com")
    # ... log in by hand in the window that appears, then back in the script:
    await context.storage_state(path="session.json")

Then pass the file to `cyberlens scan ... --session-file session.json`. Its schema
(Playwright's own, not something this tool invents) is:

    {"cookies": [{"name": ..., "value": ..., "domain": ..., ...}, ...],
     "origins": [{"origin": "https://example.com",
                  "localStorage": [{"name": ..., "value": ...}, ...]}]}
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from cyberlens.core.patterns import find_bearer_token
from cyberlens.scanners.base import ScanContext


def load_session(ctx: ScanContext, path: Path, target: str) -> tuple[bool, str]:
    """Reads a Playwright `storage_state` JSON file at `path` and applies its cookies
    and localStorage onto `ctx` — the same `auth_cookies`/`auth_local_storage`/
    `authenticated`/client wiring a successful core/auth.py login performs, so every
    scanner downstream (httpx-based and browser-based alike, via
    core/browsers.py::apply_session) treats this exactly like having logged in itself.

    Only localStorage entries whose origin's host matches `target` are applied — a
    captured session commonly includes entries for a third-party SSO/identity
    provider's own origin too, which no scanner here ever navigates to directly.

    Returns (True, detail) on success, (False, detail) on anything that stops it (file
    not found, invalid JSON, not a storage_state file, nothing usable for this
    target) — never raises, matching `core.auth.attempt_login`'s own contract.
    """
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return False, f"could not read {path}: {exc}"

    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return False, f"{path} is not valid JSON: {exc}"

    cookies = raw.get("cookies")
    origins = raw.get("origins")
    if not isinstance(cookies, list) or not isinstance(origins, list):
        return False, (
            f"{path} doesn't look like a Playwright storage_state file "
            "(missing a 'cookies' or 'origins' list)"
        )

    for cookie in cookies:
        try:
            ctx.client.cookies.set(
                cookie["name"], cookie["value"], domain=cookie.get("domain") or ""
            )
        except Exception:
            continue
    ctx.auth_cookies = cookies

    target_host = urlparse(target).netloc
    local_storage: dict[str, str] = {}
    for entry in origins:
        if not isinstance(entry, dict):
            continue
        if urlparse(entry.get("origin", "")).netloc != target_host:
            continue
        for item in entry.get("localStorage", []):
            name, value = item.get("name"), item.get("value")
            if isinstance(name, str) and isinstance(value, str):
                local_storage[name] = value
    ctx.auth_local_storage = local_storage

    if not cookies and not local_storage:
        return False, f"{path} had no cookies and no localStorage entries for {target_host}"

    token = find_bearer_token(local_storage)
    if token:
        ctx.client.headers["Authorization"] = f"Bearer {token}"

    ctx.authenticated = True
    return True, (
        f"imported session from {path}: {len(cookies)} cookie(s), "
        f"{len(local_storage)} localStorage key(s) for {target_host}"
    )
