from cyberlens.core.models import Finding, Severity
from cyberlens.core.verification import verify_findings
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput
from tests.conftest import make_ctx


def _finding(scanner: str, id_suffix: str = "x") -> Finding:
    return Finding(
        id=f"stub-{id_suffix}",
        title="Stub finding",
        severity=Severity.MEDIUM,
        description="stub",
        scanner=scanner,
    )


class _ConfirmsScanner(BaseScanner):
    name = "confirms"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        return ScannerOutput()

    async def verify(self, ctx: ScanContext, finding: Finding) -> None:
        finding.verification_status = "reproduced"
        finding.verification_note = "ok"


class _RaisesScanner(BaseScanner):
    name = "raises"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        return ScannerOutput()

    async def verify(self, ctx: ScanContext, finding: Finding) -> None:
        raise RuntimeError("target unreachable")


class _SilentScanner(BaseScanner):
    """Doesn't override verify() at all — uses BaseScanner's no-op default."""

    name = "silent"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        return ScannerOutput()


async def test_verify_findings_sets_status_from_scanner_verify(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    finding = _finding("confirms")

    await verify_findings([finding], ctx, {"confirms": _ConfirmsScanner})

    assert finding.verification_status == "reproduced"
    assert finding.verification_note == "ok"


async def test_verify_findings_turns_a_raised_exception_into_error_status(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    finding = _finding("raises")

    await verify_findings([finding], ctx, {"raises": _RaisesScanner})

    assert finding.verification_status == "error"
    assert "target unreachable" in finding.verification_note


async def test_verify_findings_leaves_default_noop_scanner_untouched(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    finding = _finding("silent")

    await verify_findings([finding], ctx, {"silent": _SilentScanner})

    assert finding.verification_status is None


async def test_verify_findings_skips_finding_whose_scanner_is_unknown(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    finding = _finding("not-registered")

    await verify_findings([finding], ctx, {})

    assert finding.verification_status is None


def test_verify_context_excluded_from_serialization():
    finding = _finding("confirms")
    finding.verify_context = {"kind": "get", "secret_internal_detail": "x"}

    assert "verify_context" not in finding.model_dump()
    assert "verify_context" not in finding.model_dump_json()


async def test_verify_findings_isolates_one_bad_probe_from_the_rest(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    good = _finding("confirms", "good")
    bad = _finding("raises", "bad")

    await verify_findings(
        [good, bad], ctx, {"confirms": _ConfirmsScanner, "raises": _RaisesScanner}
    )

    assert good.verification_status == "reproduced"
    assert bad.verification_status == "error"
