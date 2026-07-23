"""Secret-shaped string patterns shared by the `secrets` and `storage` scanners."""

from __future__ import annotations

import re

# (label, regex, cwe, cvss_score)
SECRET_PATTERNS: list[tuple[str, re.Pattern, str, float]] = [
    ("Stripe secret key", re.compile(r"sk_(live|test)_[A-Za-z0-9]{4,}"), "CWE-209", 7.5),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}"), "CWE-209", 8.6),
    ("Generic private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "CWE-209", 9.1),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "CWE-209", 7.5),
    ("GitHub personal access token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}"), "CWE-209", 8.6),
    ("GitHub fine-grained token", re.compile(r"github_pat_[A-Za-z0-9_]{22,}"), "CWE-209", 8.6),
    (
        "Firebase config",
        re.compile(r'"apiKey"\s*:\s*"AIza[0-9A-Za-z\-_]{35}"[^}]*firebaseio\.com'),
        "CWE-209",
        6.5,
    ),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "CWE-209", 7.5),
]

# Substrings in a localStorage/sessionStorage *key name* that suggest it holds
# sensitive authentication material, regardless of whether the value matches
# one of the SECRET_PATTERNS above (e.g. a raw JWT or session id has no fixed
# prefix to pattern-match on).
SENSITIVE_STORAGE_KEY_MARKERS = (
    "token",
    "jwt",
    "password",
    "secret",
    "apikey",
    "api_key",
    "auth",
    "session",
    "credential",
)


def mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:6]}{'*' * (len(value) - 10)}{value[-4:]}"
