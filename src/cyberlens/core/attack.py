"""Approximate MITRE ATT&CK Enterprise technique mapping for findings.

ATT&CK models post-compromise adversary behavior, not web application weaknesses, so
most CWEs/findings have no single "correct" technique — this table picks the one
closest, most literal technique for how each finding is actually exploited in
practice, the same approximation commercial scanners (Burp, Nessus, Qualys, ...) make
in their own ATT&CK-mapped reports. It is not exhaustive or authoritative: a finding
with no reasonably direct equivalent (CSRF, a missing Cache-Control header,
certificate expiry, ...) is left unmapped on purpose rather than forced into a
technique that doesn't really fit — see `techniques_for`'s docstring.

Mapped by `Finding.id` prefix rather than by CWE, since the same CWE (most visibly
CWE-200, Information Exposure) covers findings as different as an exposed `.env` file
and a disclosed `X-Powered-By` header, which call for different techniques.

Technique IDs/names/tactics are from the MITRE ATT&CK Enterprise matrix
(https://attack.mitre.org), current as of ATT&CK v16 — re-check there before adding
entries for a new scanner, since IDs occasionally get deprecated/renumbered.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AttackTechnique:
    id: str
    name: str
    tactic_id: str
    tactic_name: str


_TECHNIQUES: dict[str, AttackTechnique] = {
    t.id: t
    for t in (
        AttackTechnique("T1190", "Exploit Public-Facing Application", "TA0001", "Initial Access"),
        AttackTechnique("T1078", "Valid Accounts", "TA0001", "Initial Access"),
        AttackTechnique("T1189", "Drive-by Compromise", "TA0001", "Initial Access"),
        AttackTechnique("T1566", "Phishing", "TA0001", "Initial Access"),
        AttackTechnique(
            "T1195.001",
            "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
            "TA0001",
            "Initial Access",
        ),
        AttackTechnique(
            "T1195.002",
            "Supply Chain Compromise: Compromise Software Supply Chain",
            "TA0001",
            "Initial Access",
        ),
        AttackTechnique("T1059", "Command and Scripting Interpreter", "TA0002", "Execution"),
        AttackTechnique(
            "T1059.007", "Command and Scripting Interpreter: JavaScript", "TA0002", "Execution"
        ),
        AttackTechnique("T1204.001", "User Execution: Malicious Link", "TA0002", "Execution"),
        AttackTechnique("T1110", "Brute Force", "TA0006", "Credential Access"),
        AttackTechnique(
            "T1552.001", "Unsecured Credentials: Credentials In Files", "TA0006", "Credential Access"
        ),
        AttackTechnique(
            "T1552.005",
            "Unsecured Credentials: Cloud Instance Metadata API",
            "TA0006",
            "Credential Access",
        ),
        AttackTechnique("T1606", "Forge Web Credentials", "TA0006", "Credential Access"),
        AttackTechnique("T1539", "Steal Web Session Cookie", "TA0006", "Credential Access"),
        AttackTechnique("T1557", "Adversary-in-the-Middle", "TA0009", "Collection"),
        AttackTechnique("T1213", "Data from Information Repositories", "TA0009", "Collection"),
        AttackTechnique(
            "T1592.002", "Gather Victim Host Information: Software", "TA0043", "Reconnaissance"
        ),
        AttackTechnique(
            "T1590.002", "Gather Victim Network Information: DNS", "TA0043", "Reconnaissance"
        ),
        AttackTechnique(
            "T1590.005", "Gather Victim Network Information: IP Addresses", "TA0043", "Reconnaissance"
        ),
        AttackTechnique(
            "T1584.001", "Compromise Infrastructure: Domains", "TA0042", "Resource Development"
        ),
        AttackTechnique(
            "T1585.002", "Establish Accounts: Email Accounts", "TA0042", "Resource Development"
        ),
    )
}

# Checked via `finding.id.startswith(prefix)` against every entry, in this order, the
# first match wins — so a specific prefix (e.g. a particular infra_exposure
# fingerprint) must come before a shorter, more general prefix it is also an instance
# of (e.g. that scanner's generic "infra-exposed-" fallback).
_BY_ID_PREFIX: tuple[tuple[str, tuple[str, ...]], ...] = (
    # Injection / remote code paths — a confirmed hit means the application itself was
    # exploited, and for sqli/nosql no better single technique than T1190 applies.
    ("sqli-error-based-", ("T1190",)),
    ("sqli-union-based-", ("T1190", "T1213")),  # confirmed data exfiltration, not just a crash
    ("sqli-boolean-blind-", ("T1190",)),
    ("sqli-auth-bypass-confirmed-", ("T1190", "T1078")),
    ("nosql-error-based-", ("T1190",)),
    ("nosql-boolean-blind-", ("T1190",)),
    ("ldap-injection-", ("T1190",)),
    ("xxe-confirmed-", ("T1190",)),
    ("ssti-confirmed-", ("T1190", "T1059")),
    ("lfi-confirmed-", ("T1190", "T1059")),
    ("command-injection-confirmed-", ("T1190", "T1059")),
    ("command-injection-error-", ("T1190", "T1059")),
    ("xss-reflected-", ("T1059.007",)),
    ("dom-xss-confirmed-", ("T1059.007",)),
    ("csp-unsafe-inline-script", ("T1059.007",)),
    ("csp-unsafe-eval-script", ("T1059.007",)),
    ("csp-wildcard-script-source", ("T1059.007",)),
    ("csp-static-nonce-reused", ("T1059.007",)),
    ("open-redirect-", ("T1204.001",)),
    ("host-header-injection", ("T1190",)),
    ("crlf-injection-", ("T1190",)),
    ("cache-poisoning-unkeyed-x-forwarded-host", ("T1190",)),
    ("subdomain-takeover-", ("T1584.001",)),
    ("ssrf-cloud-metadata-", ("T1190", "T1552.005")),
    ("vhost-discovery-", ("T1590.005",)),
    ("origin-ip-exposed-", ("T1190", "T1590.005")),
    # Access control
    ("idor-sequential-id-", ("T1190", "T1213")),
    ("broken-access-control-missing-auth-", ("T1190", "T1213")),
    ("bfla-", ("T1190",)),
    ("graphql-field-authz-bypass-", ("T1190", "T1213")),
    ("graphql-unbounded-query-batching", ("T1110",)),
    ("deserialization-signature-detected", ("T1190",)),
    ("api-version-bola-confirmed", ("T1190",)),
    # Credentials / auth
    ("jwt-alg-none-accepted", ("T1606",)),
    ("jwt-weak-secret", ("T1606",)),
    ("jwt-rs256-alg-confusion-key-exposed", ("T1606",)),
    ("jwt-privilege-escalation-proven-", ("T1606", "T1078")),
    ("jwt-auth-no-rate-limiting", ("T1110",)),
    ("infra-exposed-mysql-default-credentials", ("T1078",)),
    ("infra-exposed-postgresql-default-credentials", ("T1078",)),
    ("infra-exposed-postgresql-no-auth", ("T1190",)),
    ("infra-exposed-redis", ("T1190",)),
    ("infra-exposed-mssql-reachable", ("T1190",)),
    ("infra-exposed-", ("T1190",)),  # generic fallback for this scanner's other fingerprints
    ("websocket-handshake-no-auth", ("T1190",)),
    ("websocket-cors-wildcard", ("T1190",)),
    ("websocket-client-script-version-disclosure", ("T1592.002",)),
    # Information exposure — split between "leaks something usable as a credential /
    # source" (T1552.001) and "just tells an attacker what the stack is" (T1592.002)
    ("phone-pii-exposure-confirmed", ("T1213",)),
    ("secrets-leak-", ("T1552.001",)),
    ("local-secrets-", ("T1552.001",)),
    ("secrets-stack-trace-disclosure", ("T1592.002",)),
    ("secrets-route-leak-in-error", ("T1592.002",)),
    ("local-env-file-not-gitignored", ("T1552.001",)),
    ("discovery-exposed-", ("T1552.001",)),  # .env, .git/config, backups, lockfiles, source maps
    ("discovery-openapi-full-schema", ("T1592.002",)),
    ("discovery-graphql-introspection", ("T1592.002",)),
    ("discovery-robots-txt-disclosure", ("T1592.002",)),
    ("discovery-trace-method-enabled", ("T1190",)),
    ("discovery-dangerous-http-methods", ("T1190",)),
    ("headers-x-powered-by", ("T1592.002",)),
    ("dns-subdomains-discovered", ("T1592.002",)),
    # Clickjacking / session theft
    ("headers-missing-clickjacking-protection", ("T1189",)),
    ("clickjacking-frame-confirmed", ("T1189",)),
    ("headers-insecure-cookies", ("T1539",)),
    ("headers-cookie-weak-samesite", ("T1539",)),
    ("headers-cors-misconfiguration", ("T1190",)),
    ("storage-sensitive-", ("T1539",)),
    ("storage-cookie-readable-via-js", ("T1539",)),
    ("storage-mixed-content", ("T1557",)),
    # Transport
    ("tls-plaintext-http", ("T1557",)),
    ("tls-weak-protocol", ("T1557",)),
    ("tls-weak-cipher", ("T1557",)),
    # Email/DNS domain hygiene
    ("email-missing-spf", ("T1566",)),
    ("email-spf-allows-all", ("T1566",)),
    ("email-missing-dmarc", ("T1566",)),
    ("email-dmarc-policy-none", ("T1566",)),
    ("email-dkim-not-confirmed", ("T1566",)),
    ("dns-zone-transfer-allowed", ("T1590.002",)),
    ("dns-dnssec-not-enabled", ("T1584.001",)),
    # Account abuse
    ("account-creation-no-bot-protection", ("T1585.002",)),
    ("mass-assignment-privilege-escalation-confirmed", ("T1190", "T1078")),
    ("mass-assignment-field-accepted", ("T1190",)),
    ("file-upload-rce-confirmed", ("T1190", "T1059")),
    ("file-upload-unrestricted-type", ("T1190",)),
    ("file-upload-accepted-dangerous-extension", ("T1190",)),
    # Supply chain
    ("local-dependency-vuln-", ("T1195.001",)),
    ("local-dangerous-js-", ("T1059",)),
    ("sri-missing-subresource-integrity", ("T1195.002",)),
    ("local-sri-missing-subresource-integrity", ("T1195.002",)),
)


def techniques_for(finding_id: str) -> list[AttackTechnique]:
    """Returns the ATT&CK techniques most directly associated with a finding, by its
    `id` prefix (see module docstring). Returns `[]` for a finding type with no entry
    above — that is the expected, honest result for a lot of findings (CSRF, a missing
    Cache-Control header, certificate expiry, ...), not a bug to fix by adding one."""
    for prefix, technique_ids in _BY_ID_PREFIX:
        if finding_id.startswith(prefix):
            return [_TECHNIQUES[tid] for tid in technique_ids]
    return []
