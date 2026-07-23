"""Email anti-spoofing DNS checks: SPF, DMARC, and (best-effort) DKIM.

Missing or weak SPF/DMARC lets attackers send phishing/spoofed email that
appears to come from this domain — relevant to a "complete" security
posture even though it's not a web-app vulnerability per se. DKIM
selectors aren't discoverable via DNS alone (they're provider-specific and
not enumerable), so this only probes a handful of common selector names —
a miss here is inconclusive, not a confirmed absence, and is reported as
informational rather than a hard finding.
"""

from __future__ import annotations

from urllib.parse import urlparse

import dns.exception
import dns.resolver

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_COMMON_DKIM_SELECTORS = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "dkim",
    "mail",
    "smtp",
    "s1",
    "s2",
)


class EmailSecurityScanner(BaseScanner):
    name = "email_security"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        domain = urlparse(ctx.target).hostname
        if not domain:
            return output

        self._check_spf(domain, output)
        self._check_dmarc(domain, output)
        self._check_dkim(domain, output)

        return output

    def _check_spf(self, domain: str, output: ScannerOutput) -> None:
        records = _query_txt(domain)
        spf_records = [r for r in records if r.lower().startswith("v=spf1")]

        if not spf_records:
            score = 5.3
            output.findings.append(
                Finding(
                    id="email-missing-spf",
                    title="Missing SPF Record",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                    cvss_score=score,
                    cwe="CWE-290",
                    description=f"No SPF (v=spf1) TXT record was found for {domain}.",
                    evidence=f"TXT records for {domain}: {records or '(none)'}",
                    impact="Without SPF, receiving mail servers cannot verify that email "
                    f"claiming to be from {domain} was sent from an authorized server, making "
                    "the domain easier to spoof in phishing campaigns.",
                    remediation="Publish an SPF TXT record listing authorized mail servers, "
                    "e.g. v=spf1 include:_spf.example.com ~all.",
                    affected_endpoint=domain,
                )
            )
            return

        spf = spf_records[0]
        if spf.rstrip().endswith("+all"):
            score = 6.5
            output.findings.append(
                Finding(
                    id="email-spf-allows-all",
                    title="SPF Record Allows Any Sender (+all)",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                    cvss_score=score,
                    cwe="CWE-290",
                    description=f"The SPF record for {domain} ends in '+all', which permits any "
                    "server to send mail as this domain.",
                    evidence=f"SPF record: {spf}",
                    impact="Effectively disables SPF's anti-spoofing protection.",
                    remediation="Replace +all with ~all (soft fail) or -all (hard fail).",
                    affected_endpoint=domain,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="SPF record present",
                    detail=f"SPF record: {spf}",
                    scanner=self.name,
                )
            )

    def _check_dmarc(self, domain: str, output: ScannerOutput) -> None:
        records = _query_txt(f"_dmarc.{domain}")
        dmarc_records = [r for r in records if r.lower().startswith("v=dmarc1")]

        if not dmarc_records:
            score = 5.3
            output.findings.append(
                Finding(
                    id="email-missing-dmarc",
                    title="Missing DMARC Record",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                    cvss_score=score,
                    cwe="CWE-290",
                    description=f"No DMARC (v=DMARC1) TXT record was found at _dmarc.{domain}.",
                    evidence=f"TXT records for _dmarc.{domain}: {records or '(none)'}",
                    impact="Without DMARC, there is no policy telling receiving mail servers "
                    "what to do with mail that fails SPF/DKIM, and no reporting visibility into "
                    "spoofing attempts.",
                    remediation="Publish a DMARC record, e.g. "
                    f"v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@{domain}.",
                    affected_endpoint=domain,
                )
            )
            return

        dmarc = dmarc_records[0]
        policy = _dmarc_tag(dmarc, "p")
        if policy == "none":
            score = 4.3
            output.findings.append(
                Finding(
                    id="email-dmarc-policy-none",
                    title="DMARC Policy Set to 'none' (Monitoring Only)",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
                    cvss_score=score,
                    cwe="CWE-290",
                    description=f"The DMARC policy for {domain} is p=none, which only requests "
                    "reporting and does not instruct receivers to quarantine or reject mail "
                    "that fails SPF/DKIM.",
                    evidence=f"DMARC record: {dmarc}",
                    impact="Spoofed mail that fails SPF/DKIM is still delivered as normal; "
                    "p=none provides visibility but no actual enforcement.",
                    remediation="Move to p=quarantine, and eventually p=reject, once DMARC "
                    "reports confirm legitimate mail flows aren't affected.",
                    affected_endpoint=domain,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="DMARC enforced",
                    detail=f"DMARC record: {dmarc}",
                    scanner=self.name,
                )
            )

    def _check_dkim(self, domain: str, output: ScannerOutput) -> None:
        for selector in _COMMON_DKIM_SELECTORS:
            records = _query_txt(f"{selector}._domainkey.{domain}")
            if any("p=" in r for r in records):
                output.passed_controls.append(
                    PassedControl(
                        label="DKIM record found",
                        detail=f"Found a DKIM key at selector '{selector}'.",
                        scanner=self.name,
                    )
                )
                return

        output.findings.append(
            Finding(
                id="email-dkim-not-confirmed",
                title="DKIM Not Confirmed (Common Selectors Checked)",
                severity=Severity.INFO,
                description=f"None of {len(_COMMON_DKIM_SELECTORS)} common DKIM selector names "
                f"resolved for {domain}.",
                evidence=f"Checked selectors: {', '.join(_COMMON_DKIM_SELECTORS)}",
                impact="DKIM selectors are provider-specific and not enumerable via DNS, so "
                "this does not confirm DKIM is actually absent — only that it isn't using one "
                "of the commonly guessed selector names. If DKIM truly isn't configured, "
                "receiving servers cannot cryptographically verify message integrity/origin, "
                "weakening anti-spoofing defenses alongside SPF/DMARC.",
                remediation="Confirm with your email provider which DKIM selector(s) are in "
                "use and verify the corresponding DNS TXT record is published.",
                affected_endpoint=domain,
            )
        )


def _query_txt(name: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    try:
        answer = resolver.resolve(name, "TXT")
    except dns.exception.DNSException:
        return []
    return [
        "".join(part.decode() if isinstance(part, bytes) else part for part in record.strings)
        for record in answer
    ]


def _dmarc_tag(record: str, tag: str) -> str | None:
    for part in record.split(";"):
        part = part.strip()
        if part.lower().startswith(f"{tag}="):
            return part.split("=", 1)[1].strip().lower()
    return None
