"""Post-scan finding verification: re-probes each finding whose scanner implements
`BaseScanner.verify()`, so the report can say a finding reproduced on a fresh, independent
request rather than resting solely on the single probe that first produced it.

Mirrors, in a lightweight deterministic form, what a human pentester does before writing
up a tool's output: double-check it still holds before trusting it. Today this is
implemented for the findings each scanner itself already labels heuristic (the
boolean-blind SQLi/NoSQLi checks) — see each scanner's own `verify()` for why other
"(Needs Manual Verification)" findings (bfla, csrf, account_creation) are judgment calls no
re-probe can resolve, and stay unverified by design.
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
