"""Boundary/edge-case parameter fuzzing (improper input validation).

Distinct from the injection-specific scanners (sqli/nosql_injection/ssti/
command_injection/ldap_injection): those send payloads that exploit a
*specific* unsafe sink (SQL/NoSQL/template/shell/LDAP). This scanner instead
sends generically malformed values (empty, absurdly long, negative,
overflowing, null-byte, unicode/control-character) that a well-written
input validator should reject cleanly regardless of what the value is used
for — and flags cases where the server instead crashes (5xx it didn't
return for a benign value), especially when a stack trace leaks in the
response. This is CWE-20 (Improper Input Validation), not any one injection
class. Only tests GET-based inputs always; POST form fields require
`--active-forms`, same convention as every other candidate-based scanner.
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
_BENIGN_VALUE = "1"

# (label, payload) — deliberately not injection payloads, just malformed input
# a robust validator should reject with a clean 4xx, not a 5xx crash.
_FUZZ_PAYLOADS: list[tuple[str, str]] = [
    ("empty string", ""),
    ("very long string (5000 chars)", "A" * 5000),
    ("negative number", "-1"),
    ("integer overflow", "9" * 30),
    ("null byte", "test\x00null"),
    ("unicode/control characters", "üñïçödé™<>{}[]%0d%0a"),
]

_STACK_TRACE_MARKERS = [
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"at Object\.<anonymous>"),
    re.compile(r"\.js:\d+:\d+"),
    re.compile(r"Fatal error:"),
    re.compile(r"Exception in thread"),
    re.compile(r"System\.[A-Za-z.]+Exception"),
]


class ParamFuzzingScanner(BaseScanner):
    name = "param_fuzzing"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        get_candidates = get_testable_params(ctx)[:_MAX_CANDIDATES]
        post_forms = post_testable_forms(ctx)

        for param_name, base_url in get_candidates:
            finding = await self._fuzz_get_param(ctx, param_name, base_url)
            if finding:
                output.findings.append(finding)

        for form in post_forms:
            target_field = form.fields[0].name
            finding = await self._fuzz_post_form(ctx, form, target_field)
            if finding:
                output.findings.append(finding)

        if not get_candidates and not post_forms:
            note = "" if ctx.active_forms else "; POST forms require --active-forms to test"
            output.passed_controls.append(
                PassedControl(
                    label="No parameters found to fuzz",
                    detail=f"No GET parameters/forms were discovered{note}.",
                    scanner=self.name,
                )
            )
        elif not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No input validation issues found",
                    detail=f"Tested {len(get_candidates)} GET parameter(s) and {len(post_forms)} "
                    f"POST form(s) against {len(_FUZZ_PAYLOADS)} boundary/edge-case payloads "
                    "each; none triggered a server error.",
                    scanner=self.name,
                )
            )

        return output

    async def _fuzz_get_param(self, ctx: ScanContext, param_name: str, base_url: str) -> Finding | None:
        async def fetch(payload: str) -> httpx.Response:
            return await ctx.client.get(inject_param(base_url, param_name, payload))

        location = inject_param(base_url, param_name, "<payload>")
        return await self._probe(fetch, param_name, location, method="GET")

    async def _fuzz_post_form(self, ctx: ScanContext, form, target_field: str) -> Finding | None:
        base_data = {field.name: _BENIGN_VALUE for field in form.fields}

        async def fetch(payload: str) -> httpx.Response:
            data = dict(base_data)
            data[target_field] = payload
            return await ctx.client.post(form.action, data=data)

        return await self._probe(fetch, target_field, form.action, method="POST")

    async def _probe(self, fetch, param_name: str, location: str, method: str) -> Finding | None:
        try:
            baseline = await fetch(_BENIGN_VALUE)
        except httpx.HTTPError:
            return None

        digest = hashlib.sha1(f"{method}:{location}:{param_name}".encode()).hexdigest()[:10]

        for label, payload in _FUZZ_PAYLOADS:
            try:
                response = await fetch(payload)
            except httpx.HTTPError:
                continue

            if response.status_code < 500 or baseline.status_code >= 500:
                continue

            stack_trace_match = next(
                (m.group(0) for p in _STACK_TRACE_MARKERS if (m := p.search(response.text))), None
            )
            score = 6.5 if stack_trace_match else 5.3
            return Finding(
                id=f"param-fuzzing-server-error-{digest}",
                title=f"Unhandled Server Error on Malformed Input in '{param_name}'",
                severity=severity_from_score(score),
                cvss_vector=(
                    "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L"
                    if stack_trace_match
                    else "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"
                ),
                cvss_score=score,
                cwe="CWE-20",
                description=f"Sending a {label} value for '{param_name}' triggers an HTTP "
                f"{response.status_code} server error, where a benign value returns "
                f"HTTP {baseline.status_code}."
                + (" A stack trace is disclosed in the response." if stack_trace_match else ""),
                evidence=f"{method} {location} with payload ({label}) {payload[:80]!r} -> "
                f"HTTP {response.status_code}"
                + (f"; matched stack-trace marker: {stack_trace_match!r}" if stack_trace_match else ""),
                impact="Unhandled exceptions on malformed input indicate missing input "
                "validation; at minimum this is a reliability/DoS risk (any client can crash "
                "the handler), and a leaked stack trace additionally discloses internal "
                "implementation details useful for crafting further attacks.",
                remediation="Validate and sanitize this input (type, length, range) before use, "
                "and ensure the application returns a generic error page instead of a raw stack "
                "trace on unexpected exceptions.",
                affected_endpoint=location,
            )

        return None
