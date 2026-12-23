"""Core data models shared by scanners, the engine, and the reporting layer."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field, computed_field

from cyberlens.core.attack import AttackTechnique, techniques_for

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def sort_key(self) -> int:
        return _SEVERITY_ORDER[self.value]

    @property
    def color(self) -> str:
        """Hex color used by the report template, matching the sample PDF palette."""
        return {
            Severity.CRITICAL: "#c0392b",
            Severity.HIGH: "#e67e22",
            Severity.MEDIUM: "#d4ac0d",
            Severity.LOW: "#2980b9",
            Severity.INFO: "#7f8c8d",
        }[self]


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    cvss_vector: str | None = None
    cvss_score: float | None = None
    cwe: str | None = None
    description: str
    evidence: str | None = None
    impact: str | None = None
    remediation: str | None = None
    affected_endpoint: str | None = None
    scanner: str = Field(
        default="", description="Name of the scanner module that produced this finding"
    )
    screenshot_base64: str | None = Field(
        default=None,
        description="PNG screenshot (base64-encoded) captured as visual proof, when a "
        "browser-based check confirmed the finding (e.g. XSS execution, a successful "
        "clickjacking iframe embed).",
    )
    baseline_status: str | None = Field(
        default=None,
        description="'new' or 'existing', set by the CLI's `--baseline` diff against a "
        "previous JSON report (see cli.py). None when no baseline was given.",
    )
    verification_status: str | None = Field(
        default=None,
        description="Set by the post-scan verification stage (core/verification.py), for "
        "findings whose scanner implements `verify()`: 'reproduced' (the condition that "
        "produced this finding held again on a fresh, independent re-probe), "
        "'not_reproduced' (it did not — a signal against a false positive, surfaced to the "
        "report rather than silently dropped), or 'error' (the re-probe itself failed, e.g. "
        "the target became unreachable). None means no scanner-specific re-verification ran "
        "for this finding — most findings are a deterministic signature match that doesn't "
        "need a second opinion; see each scanner's verify() for which findings do.",
    )
    verification_note: str | None = Field(
        default=None,
        description="Human-readable detail set alongside verification_status.",
    )
    verify_context: dict | None = Field(
        default=None,
        exclude=True,
        description="Internal-only: enough state for this finding's scanner to replay the "
        "exact probe that produced it (never serialized into JSON/SARIF/the report — see "
        "exclude=True). None for scanners that don't implement verify().",
    )
    poc_context: dict | None = Field(
        default=None,
        exclude=True,
        description="Internal-only: enough state to build a standalone PoC reproduction "
        "script for this finding (see core/poc_export.py). Separate from verify_context "
        "because some findings have one without the other. None if no PoC generator "
        "handles this finding's id.",
    )
    poc_script: str | None = Field(
        default=None,
        description="A standalone, dependency-free Python script that replays the exact "
        "HTTP exchange that produced this finding, generated post-scan from poc_context "
        "(see core/poc_export.py). None for findings no generator covers.",
    )
    exploit_context: dict | None = Field(
        default=None,
        exclude=True,
        description="Internal-only: enough state for the bounded offensive module (see "
        "core/exploitation.py) to replay this finding's probe with a different payload, "
        "to demonstrate real-world impact beyond the original detection. Separate from "
        "verify_context/poc_context because it targets a different payload shape (e.g. a "
        "different UNION SELECT column expression) than either. None unless a handler "
        "covers this finding's id.",
    )
    exploitation_proof: str | None = Field(
        default=None,
        description="Human-readable proof of real-world impact captured by the bounded "
        "offensive module, only when --offensive was passed and a handler covers this "
        "finding's id (e.g. the database engine/version extracted through a confirmed "
        "UNION-based SQL injection). Never a real application/customer data value — see "
        "core/exploitation.py for exactly what each handler does and does not read.",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def attack_techniques(self) -> list[AttackTechnique]:
        """MITRE ATT&CK Enterprise techniques this finding's weakness is most directly
        associated with (see core/attack.py for the mapping and its caveats). Computed
        from `id` rather than stored, so it's also available for findings loaded from
        a report written before this field existed (e.g. a `--baseline` JSON)."""
        return techniques_for(self.id)


class PassedControl(BaseModel):
    label: str
    detail: str
    scanner: str = ""


class AttackPath(BaseModel):
    """A deterministic correlation between two or more already-reported findings that
    combine into a worse outcome than either implies alone — see core/attack_paths.py.
    Not a new vulnerability class on its own: every finding_id here also appears as its
    own Finding in the report."""

    title: str
    description: str
    severity: Severity
    finding_ids: list[str] = Field(default_factory=list)


class FormField(BaseModel):
    name: str
    type: str = "text"
    selector: str | None = Field(
        default=None,
        description="CSS selector to locate this exact field in the rendered page, when it "
        "was identified by something other than a `name` attribute (id, placeholder, or "
        "aria-label — common for JS-controlled inputs with no `name` at all). None means "
        "`[name=\"...\"]` is reliable and no override is needed.",
    )


class DiscoveredForm(BaseModel):
    page_url: str
    action: str
    method: str = "get"
    fields: list[FormField] = Field(default_factory=list)
    inferred: bool = Field(
        default=False,
        description="True if this form was reconstructed from loose <input> elements with "
        "no wrapping <form> tag (common in JS single-page apps that submit via a fetch/XHR "
        "call instead of a native form POST) — `action` is just the page URL, not the real "
        "submission endpoint, which can't be known without executing the page's JavaScript.",
    )


class ScanResult(BaseModel):
    target: str
    ip: str | None = None
    scan_date: str
    tech_fingerprint: dict[str, str] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    passed_controls: list[PassedControl] = Field(default_factory=list)
    attack_paths: list[AttackPath] = Field(
        default_factory=list,
        description="Deterministic correlations between findings already in `findings` that "
        "combine into a worse outcome together — see core/attack_paths.py. Computed after "
        "verification, from the final finding list.",
    )
    discovered_endpoints: list[str] = Field(
        default_factory=list,
        description="Every path/URL confirmed reachable by discovery/crawler (sensitive "
        "paths, OpenAPI/GraphQL/robots.txt-declared paths), for the report's endpoint table.",
    )
    discovered_pages: list[str] = Field(
        default_factory=list,
        description="Full URLs the crawler actually visited (same-origin, HTML pages).",
    )
    discovered_forms: list[DiscoveredForm] = Field(
        default_factory=list,
        description="Forms the crawler found on discovered_pages, for the report's forms table.",
    )
    errors: list[str] = Field(
        default_factory=list, description="Non-fatal scanner errors (e.g. timeouts)"
    )
    ai_executive_summary: str | None = Field(
        default=None,
        description="AI-generated executive summary prose, when at least one configured "
        "LLM provider/model succeeded. Falls back to a static templated summary if absent.",
    )
    ai_summary_provider: str | None = Field(
        default=None, description="Which provider/model produced ai_executive_summary."
    )

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return min((f.severity for f in self.findings), key=lambda s: s.sort_key)

    @property
    def findings_sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.severity.sort_key)

    @property
    def actionable_findings_sorted(self) -> list[Finding]:
        """findings_sorted excluding INFO severity — informational facts (e.g. a
        discovered site map) aren't remediation actions and don't belong in a
        prioritized recommendations list."""
        return [f for f in self.findings_sorted if f.severity != Severity.INFO]
