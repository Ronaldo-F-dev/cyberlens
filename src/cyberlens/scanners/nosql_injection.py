"""NoSQL injection testing (error-based + boolean-blind, MongoDB-flavored).

Follows the same two techniques as sqli.py, with NoSQL-specific payloads
and error signatures: MongoDB's `$where`/`$ne`-style JavaScript operator
injection rather than SQL syntax. Only tests GET-based inputs always;
POST form fields require `--active-forms`.
"""

from __future__ import annotations

import hashlib
import re

import httpx

from cyberlens.core.candidates import get_testable_params, inject_param, post_testable_forms
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 15
_LENGTH_TOLERANCE_BYTES = 40

_ERROR_PAYLOAD = "'||'1'=='1"
_BOOLEAN_TRUE = "' || '1'=='1"
_BOOLEAN_FALSE = "' || '1'=='2"
_BENIGN_VALUE = "1"

_NOSQL_ERROR_SIGNATURES = [
    re.compile(r"MongoError", re.IGNORECASE),
    re.compile(r"MongoServerError", re.IGNORECASE),
    re.compile(r"BSONError", re.IGNORECASE),
    re.compile(r"E11000 duplicate key", re.IGNORECASE),
    re.compile(r"CastError", re.IGNORECASE),
    re.compile(r"ValidationError.*mongoose", re.IGNORECASE),
]


class NoSQLInjectionScanner(BaseScanner):
    name = "nosql_injection"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        get_candidates = get_testable_params(ctx)[:_MAX_CANDIDATES]
        post_forms = post_testable_forms(ctx)

        for param_name, base_url in get_candidates:
            finding = await self._test_get_param(ctx, param_name, base_url)
            if finding:
                output.findings.append(finding)

        for form in post_forms:
            target_field = form.fields[0].name
            finding = await self._test_post_form(ctx, form, target_field)
            if finding:
                output.findings.append(finding)

        if not get_candidates and not post_forms:
            note = "" if ctx.active_forms else "; POST forms require --active-forms to test"
            output.passed_controls.append(
                PassedControl(
                    label="No injectable parameters found",
                    detail=f"No GET parameters/forms were discovered{note}.",
                    scanner=self.name,
                )
            )
        elif not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No NoSQL injection detected",
                    detail=f"Tested {len(get_candidates)} GET parameter(s) and {len(post_forms)} "
                    "POST form(s) with NoSQL operator-injection payloads; none indicated "
                    "injection.",
                    scanner=self.name,
                )
            )

        return output

    async def _test_get_param(self, ctx: ScanContext, param_name: str, base_url: str) -> Finding | None:
        async def fetch(payload: str) -> httpx.Response:
            return await ctx.client.get(inject_param(base_url, param_name, payload))

        location = inject_param(base_url, param_name, "<payload>")
        verify_context = {"kind": "get", "base_url": base_url, "param_name": param_name}
        return await self._probe(fetch, param_name, location, method="GET", verify_context=verify_context)

    async def _test_post_form(self, ctx: ScanContext, form, target_field: str) -> Finding | None:
        base_data = {field.name: _BENIGN_VALUE for field in form.fields}

        async def fetch(payload: str) -> httpx.Response:
            data = dict(base_data)
            data[target_field] = payload
            return await ctx.client.post(form.action, data=data)

        verify_context = {
            "kind": "post",
            "action": form.action,
            "data": base_data,
            "target_field": target_field,
        }
        return await self._probe(
            fetch, target_field, form.action, method="POST", verify_context=verify_context
        )

    async def verify(self, ctx: ScanContext, finding: Finding) -> None:
        """Re-runs the boolean-blind true/false/baseline probe on a fresh, independent
        set of requests — see sqli.py's identical verify() for why only the boolean-based
        finding (not the error-based one) is re-probed here."""
        info = finding.verify_context
        if not info or info.get("kind") not in ("get", "post"):
            return

        async def fetch(payload: str) -> httpx.Response:
            if info["kind"] == "get":
                return await ctx.client.get(inject_param(info["base_url"], info["param_name"], payload))
            data = dict(info["data"])
            data[info["target_field"]] = payload
            return await ctx.client.post(info["action"], data=data)

        try:
            baseline = await fetch(_BENIGN_VALUE)
            true_response = await fetch(_BOOLEAN_TRUE)
            false_response = await fetch(_BOOLEAN_FALSE)
        except httpx.HTTPError as exc:
            finding.verification_status = "error"
            finding.verification_note = f"Re-probe request failed: {exc!r}"
            return

        if _looks_boolean_injectable(baseline, true_response, false_response):
            finding.verification_status = "reproduced"
            finding.verification_note = (
                "The true/false response difference reproduced on an independent re-probe."
            )
        else:
            finding.verification_status = "not_reproduced"
            finding.verification_note = (
                "The true/false response difference did NOT reproduce on a second, "
                "independent probe — likely a false positive from page-to-page variation "
                "rather than real injection. Still shown below for manual review, not "
                "dropped automatically."
            )

    async def _probe(
        self, fetch, param_name: str, location: str, method: str, verify_context: dict
    ) -> Finding | None:
        try:
            baseline = await fetch(_BENIGN_VALUE)
        except httpx.HTTPError:
            return None

        digest = hashlib.sha1(f"{method}:{location}:{param_name}".encode()).hexdigest()[:10]

        try:
            error_response = await fetch(_ERROR_PAYLOAD)
        except httpx.HTTPError:
            error_response = None
        if error_response is not None:
            for pattern in _NOSQL_ERROR_SIGNATURES:
                match = pattern.search(error_response.text)
                if match:
                    score = 9.8
                    return Finding(
                        id=f"nosql-error-based-{digest}",
                        title=f"NoSQL Injection (Error-Based) in '{param_name}'",
                        severity=severity_from_score(score),
                        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        cvss_score=score,
                        cwe="CWE-943",
                        description=f"Injecting a NoSQL operator payload into '{param_name}' "
                        "triggers a database error reflected in the response, confirming the "
                        "input reaches a NoSQL query unsanitized.",
                        evidence=f"{method} {location} with payload {_ERROR_PAYLOAD!r} -> "
                        f"database error signature matched: {match.group(0)!r}",
                        impact="An attacker can manipulate the query logic to bypass "
                        "authentication or read/modify data outside intended access, via "
                        "operator injection ($ne, $gt, $where, etc.).",
                        remediation="Use a query builder/ODM that treats input as data, never "
                        "as an operator; explicitly reject non-scalar (object/array) input for "
                        "fields that should only ever be strings/numbers.",
                        affected_endpoint=location,
                    )

        try:
            true_response = await fetch(_BOOLEAN_TRUE)
            false_response = await fetch(_BOOLEAN_FALSE)
        except httpx.HTTPError:
            return None

        if _looks_boolean_injectable(baseline, true_response, false_response):
            score = 7.5
            return Finding(
                id=f"nosql-boolean-blind-{digest}",
                verify_context=verify_context,
                title=f"Possible Blind NoSQL Injection in '{param_name}' (Needs Manual Verification)",
                severity=severity_from_score(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score=score,
                cwe="CWE-943",
                description=f"Injecting always-true vs. always-false NoSQL operator conditions "
                f"into '{param_name}' produces meaningfully different responses — a heuristic "
                "signal of blind NoSQL injection, not a certainty.",
                evidence=f"{method} {location}: true-condition ({_BOOLEAN_TRUE!r}) and "
                f"false-condition ({_BOOLEAN_FALSE!r}) payloads produced different response "
                "sizes/status codes.",
                impact="If confirmed, an attacker can extract data or bypass authentication "
                "via blind NoSQL operator injection even without visible error messages.",
                remediation="Use a query builder/ODM that treats input as data, never as an "
                "operator. Manually verify this finding — boolean-based heuristics can "
                "false-positive on naturally dynamic pages.",
                affected_endpoint=location,
            )

        return None


def _looks_boolean_injectable(
    baseline: httpx.Response, true_response: httpx.Response, false_response: httpx.Response
) -> bool:
    if true_response.status_code != false_response.status_code:
        return True

    true_len = len(true_response.content)
    false_len = len(false_response.content)
    baseline_len = len(baseline.content)

    if abs(true_len - false_len) <= _LENGTH_TOLERANCE_BYTES:
        return False

    return abs(true_len - baseline_len) < abs(false_len - baseline_len)
