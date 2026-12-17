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

# SSRF reaching the cloud metadata service proves the request can retrieve
# whatever that service holds (commonly short-lived IAM credentials), but
# doesn't by itself prove those credentials are live or grant anything real.
# A long-lived credential for the same kind of infrastructure found
# independently (in a JS bundle, a leaked .env/.git config, ...) points at
# the same underlying weakness — credentials for this stack are generally
# too exposed — and makes the SSRF path worth prioritizing immediately
# rather than filed as "theoretical until proven otherwise".
_SSRF_CLOUD_METADATA_PREFIX = "ssrf-cloud-metadata-"
_SECRETS_LEAK_PREFIX = "secrets-leak-"

# The classic request patterns a WAF/CDN's managed rule set exists
# specifically to catch: injection payloads (SQL/command/template/LDAP/NoSQL/
# XML), reflected script content, a known SSRF path to cloud metadata, and
# well-known sensitive paths many CDN configs block by default (dotfiles,
# backup archives, Spring Boot Actuator management endpoints). If the origin
# IP is directly reachable, every one of these already-confirmed findings is
# proven exploitable with zero WAF filtering in the way — the WAF isn't real
# protection against them, only against requests that happen to go through it.
_WAF_TARGETED_PREFIXES = (
    "sqli-error-based-",
    "sqli-union-based-",
    "sqli-boolean-blind-",
    "sqli-auth-bypass-confirmed-",
    "xss-reflected-",
    "dom-xss-confirmed-",
    "command-injection-confirmed-",
    "ssti-confirmed-",
    "lfi-confirmed-",
    "xxe-confirmed-",
    "nosql-error-based-",
    "nosql-boolean-blind-",
    "ldap-injection-",
    "ssrf-cloud-metadata-",
)
_WAF_TARGETED_EXACT_IDS = frozenset(
    {
        "deserialization-signature-detected",
        "discovery-exposed-.env",
        "discovery-exposed-.git-config",
        "discovery-exposed-actuator-env",
        "discovery-exposed-actuator-heapdump",
        "discovery-exposed-backup.sql",
        "discovery-exposed-db.sql",
        "discovery-exposed-backup.zip",
        "discovery-exposed-www.zip",
        "discovery-exposed-backup.tar.gz",
    }
)
_ORIGIN_IP_EXPOSED_PREFIX = "origin-ip-exposed-"
_VHOST_DISCOVERY_PREFIX = "vhost-discovery-"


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

    ssrf_metadata = [f for f in findings if f.id.startswith(_SSRF_CLOUD_METADATA_PREFIX)]
    leaked_secrets = [f for f in findings if f.id.startswith(_SECRETS_LEAK_PREFIX)]
    if ssrf_metadata and leaked_secrets:
        paths.append(
            AttackPath(
                title="Cloud credentials exposed through two independent paths",
                description="An SSRF finding reaches the cloud instance metadata service "
                "(which commonly hands back live IAM credentials), and a separate leaked "
                "secret was found independently elsewhere on this target. Worth "
                "investigating together: both point at the same underlying weakness — "
                "credentials for this infrastructure are too exposed — and an attacker "
                "already holding the SSRF-obtained token may find the leaked secret grants "
                "further access.",
                severity=Severity.CRITICAL,
                finding_ids=[f.id for f in ssrf_metadata] + [f.id for f in leaked_secrets],
            )
        )

    origin_exposed = [f for f in findings if f.id.startswith(_ORIGIN_IP_EXPOSED_PREFIX)]
    waf_targeted = [
        f
        for f in findings
        if f.id.startswith(_WAF_TARGETED_PREFIXES) or f.id in _WAF_TARGETED_EXACT_IDS
    ]
    if origin_exposed and waf_targeted:
        titles = ", ".join(sorted({f.title for f in waf_targeted}))
        paths.append(
            AttackPath(
                title="WAF/CDN protection is bypassable, exposing every injection finding directly",
                description=f"The origin server is directly reachable at {len(origin_exposed)} "
                f"IP(es) found behind the WAF/CDN in front of it, and {len(waf_targeted)} "
                f"separate finding(s) rely on exactly the kind of request pattern a WAF/CDN "
                f"typically filters: {titles}. Sending these requests straight to the origin "
                "IP (with the original Host header) skips any WAF/CDN filtering entirely — "
                "the WAF is not real protection against these findings, only against traffic "
                "that happens to route through it.",
                severity=Severity.CRITICAL,
                finding_ids=[f.id for f in origin_exposed] + [f.id for f in waf_targeted],
            )
        )

    vhost_findings = [f for f in findings if f.id.startswith(_VHOST_DISCOVERY_PREFIX)]
    if origin_exposed and vhost_findings:
        hosts = ", ".join(sorted({f.affected_endpoint or f.title for f in vhost_findings}))
        paths.append(
            AttackPath(
                title="Hidden environments are reachable directly at the origin",
                description=f"{len(vhost_findings)} hidden/non-production virtual host(s) "
                f"were discovered via Host-header probing ({hosts}), and the origin server "
                "behind the WAF/CDN is directly reachable. Whatever network-level "
                "restriction was assumed to gate access to these hidden environments (a "
                "reverse-proxy routing rule, a CDN-only DNS record) does not apply once a "
                "request goes straight to the origin IP with the discovered Host header — "
                "the hidden environment is exactly as reachable as the production one.",
                severity=Severity.HIGH,
                finding_ids=[f.id for f in origin_exposed] + [f.id for f in vhost_findings],
            )
        )

    return paths
