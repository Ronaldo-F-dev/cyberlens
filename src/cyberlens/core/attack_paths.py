"""Deterministic attack-path correlation: looks for a short, explicit set of
known high-value combinations among the findings a scan already produced,
and surfaces them as a distinct `AttackPath` — not a new vulnerability
class on its own (every finding it references is already in the report),
but a statement about how two or more already-reported findings combine
into a worse outcome than either implies alone.

This is NOT autonomous multi-step attack planning: there is no reasoning
about novel combinations, no LLM deciding what to try next, nothing
dynamic. It is a short, hand-curated, deterministic rule set matching
finding id prefixes — the same kind of correlation a human reviewing the
raw finding list would make instantly, just automated so it isn't missed
in a long report. Scoped this way on purpose: CyberLens stays a
deterministic tool, not an agent that decides what to do with a finding
once it exists. Each rule here is justified individually in its own
comment — a rule is added only when the combination is concretely,
causally worse together, never just because two findings happen to
co-occur.
"""

from __future__ import annotations

from cyberlens.core.models import AttackPath, Finding, Severity

# Every one of these, confirmed on its own, already means "real administrative/
# privileged access was obtained" (not a heuristic "needs manual verification"
# finding) — see each scanner's own module docstring. Two or more together isn't
# just "worse", it's a different claim: access control is broken systemically
# across the application, not in one isolated spot a single fix could close.
_ADMIN_ACCESS_PREFIXES = (
    "jwt-privilege-escalation-proven-",
    "bfla-confirmed-",
    "sqli-auth-bypass-confirmed-",
    "mass-assignment-privilege-escalation-confirmed",
    "graphql-field-authz-bypass-",
)

# A confirmed XSS already means arbitrary JavaScript runs in a victim's browser
# on this origin; "missing HttpOnly" on its own just means a cookie is readable
# by JS *if* an attacker can already run JS there. Together, the XSS doesn't just
# run attacker JavaScript — it hands the attacker the victim's session outright,
# with no further exploitation step needed.
_XSS_PREFIXES = ("xss-reflected-", "dom-xss-confirmed-")
_MISSING_HTTPONLY_ID = "storage-cookie-readable-via-js"


def correlate_findings(findings: list[Finding]) -> list[AttackPath]:
    paths: list[AttackPath] = []

    admin_access = [f for f in findings if f.id.startswith(_ADMIN_ACCESS_PREFIXES)]
    if len(admin_access) >= 2:
        titles = ", ".join(sorted({f.title for f in admin_access}))
        paths.append(
            AttackPath(
                title="Multiple independent paths to administrative access",
                description=f"{len(admin_access)} separate, independently confirmed findings "
                f"each grant real administrative or privileged access on their own: {titles}. "
                "This is not one isolated bug — access control appears to be broken "
                "systemically across the application, not just in one spot a single fix "
                "would close.",
                severity=Severity.CRITICAL,
                finding_ids=[f.id for f in admin_access],
            )
        )

    xss_findings = [f for f in findings if f.id.startswith(_XSS_PREFIXES)]
    httponly_finding = next((f for f in findings if f.id == _MISSING_HTTPONLY_ID), None)
    if xss_findings and httponly_finding:
        paths.append(
            AttackPath(
                title="Confirmed XSS can steal the session cookie directly",
                description=f"{len(xss_findings)} confirmed XSS finding(s) execute arbitrary "
                "JavaScript in a victim's browser on this origin, and the session cookie is "
                "readable via `document.cookie` (missing the HttpOnly flag). Together: a "
                "single crafted link doesn't just run attacker JavaScript here — it hands the "
                "attacker the victim's session outright.",
                severity=Severity.CRITICAL,
                finding_ids=[f.id for f in xss_findings] + [httponly_finding.id],
            )
        )

    return paths
