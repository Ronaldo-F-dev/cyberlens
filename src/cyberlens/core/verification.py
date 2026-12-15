"""Post-scan finding verification: re-probes each finding whose scanner implements
`BaseScanner.verify()`, so the report can say a finding reproduced on a fresh, independent
request rather than resting solely on the single probe that first produced it.

Mirrors, in a lightweight deterministic form, what a human pentester does before writing
up a tool's output: double-check it still holds before trusting it. Implemented for every
finding whose own detection is a reproducible, deterministic signal — a true/false
response difference (boolean-blind SQLi/NoSQLi), an anonymous-vs-forged-credential access
comparison (jwt_auth's privilege-escalation proof, bfla's anonymous-access finding,
sqli_auth_bypass, mass_assignment's confirmed finding). See each scanner's own `verify()`
for why a *judgment call* no re-probe can resolve — whether an account a human controls is
legitimately an administrator (bfla's authenticated/heuristic finding, csrf,
account_creation, mass_assignment's response-echo heuristic finding) — stays unverified
by design instead.
"""

from __future__ import annotations

from cyberlens.core.models import Finding
from cyberlens.scanners.base import BaseScanner, ScanContext


async def verify_findings(
    findings: list[Finding],
    ctx: ScanContext,
    scanners: dict[str, type[BaseScanner]],
) -> None:
    """Mutates each finding's verification_status/verification_note in place.

    One bad re-probe (an exception from a scanner's verify()) never aborts the rest —
    it's recorded as that single finding's verification_status='error' instead, matching
    the engine's own non-fatal-errors philosophy for the original scan.
    """
    for finding in findings:
        scanner_cls = scanners.get(finding.scanner)
        if scanner_cls is None:
            continue
        try:
            await scanner_cls().verify(ctx, finding)
        except Exception as exc:  # noqa: BLE001 - a bad re-probe must not break the report
            finding.verification_status = "error"
            finding.verification_note = f"Verification probe failed: {exc!r}"
