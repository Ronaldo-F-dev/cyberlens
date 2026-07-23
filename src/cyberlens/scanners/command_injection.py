"""OS command injection testing (error/output-signature based).

Injects shell metacharacter payloads designed to either (a) run a benign,
recognizable command (`id`) whose output has a very distinctive shape
(`uid=...`), or (b) break shell syntax in a way that produces a
recognizable shell error. Both are detectable without needing to guess
what the underlying command's normal output looks like.

Deliberately does not attempt time-based blind detection (`; sleep 5`
and friends): like time-based blind SQLi, it works, but deliberately
stalling the target for several seconds per parameter is a heavier
footprint than this tool's other checks default to — see sqli.py's
docstring for the same reasoning. This means genuinely blind command
injection with no reflected output can be missed here; that's an
honest limitation of an error/output-based-only approach.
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
_BENIGN_VALUE = "test"

# (label, payload, response pattern confirming execution)
_OUTPUT_PAYLOADS = [
    ("; id", re.compile(r"uid=\d+.*gid=\d+")),
    ("| id", re.compile(r"uid=\d+.*gid=\d+")),
    ("`id`", re.compile(r"uid=\d+.*gid=\d+")),
    ("$(id)", re.compile(r"uid=\d+.*gid=\d+")),
]

_ERROR_SIGNATURES = [
    re.compile(r"sh: \d+: .*: (not found|command not found)"),
    re.compile(r"is not recognized as an internal or external command"),
    re.compile(r"/bin/sh: .*: command not found"),
    re.compile(r"cannot execute binary file"),
]
_BROKEN_SYNTAX_PAYLOAD = "; cyberlens_nonexistent_cmd_9f3a1 ;"


class CommandInjectionScanner(BaseScanner):
    name = "command_injection"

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
                    label="No OS command injection detected",
                    detail=f"Tested {len(get_candidates)} GET parameter(s) and {len(post_forms)} "
                    "POST form(s) with command-injection payloads; none showed command output "
                    "or a shell error (blind injection with no reflected output would not be "
                    "caught by this check).",
                    scanner=self.name,
                )
            )

        return output

    async def _test_get_param(self, ctx: ScanContext, param_name: str, base_url: str) -> Finding | None:
        async def fetch(payload: str) -> httpx.Response:
            return await ctx.client.get(inject_param(base_url, param_name, payload))

        location = inject_param(base_url, param_name, "<payload>")
        return await self._probe(fetch, param_name, location, method="GET")

    async def _test_post_form(self, ctx: ScanContext, form, target_field: str) -> Finding | None:
        base_data = {field.name: _BENIGN_VALUE for field in form.fields}

        async def fetch(payload: str) -> httpx.Response:
            data = dict(base_data)
            data[target_field] = payload
            return await ctx.client.post(form.action, data=data)

        return await self._probe(fetch, target_field, form.action, method="POST")

    async def _probe(self, fetch, param_name: str, location: str, method: str) -> Finding | None:
        digest = hashlib.sha1(f"{method}:{location}:{param_name}".encode()).hexdigest()[:10]

        for payload, output_pattern in _OUTPUT_PAYLOADS:
            try:
                response = await fetch(payload)
            except httpx.HTTPError:
                continue
            if output_pattern.search(response.text):
                score = 9.8
                return Finding(
                    id=f"command-injection-confirmed-{digest}",
                    title=f"OS Command Injection in '{param_name}'",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    cvss_score=score,
                    cwe="CWE-78",
                    description=f"Injecting a shell metacharacter payload into '{param_name}' "
                    "causes an injected command (`id`) to actually execute, with its output "
                    "reflected in the response.",
                    evidence=f"{method} {location} with payload {payload!r} -> response "
                    "contains command output matching /uid=\\d+.*gid=\\d+/.",
                    impact="Full OS command injection: an attacker can run arbitrary "
                    "commands with the privileges of the application process.",
                    remediation="Never pass user input to a shell/subprocess call. Use "
                    "language-native APIs that don't invoke a shell (e.g. subprocess with a "
                    "list of args and shell=False), and validate/allow-list input strictly if "
                    "a shell call is unavoidable.",
                    affected_endpoint=location,
                )

        try:
            error_response = await fetch(_BROKEN_SYNTAX_PAYLOAD)
        except httpx.HTTPError:
            return None

        for pattern in _ERROR_SIGNATURES:
            if pattern.search(error_response.text):
                score = 8.6
                return Finding(
                    id=f"command-injection-error-{digest}",
                    title=f"Possible OS Command Injection in '{param_name}' (Shell Error Observed)",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    cvss_score=score,
                    cwe="CWE-78",
                    description=f"Injecting broken shell syntax into '{param_name}' produced a "
                    "shell error message, indicating the input reaches a shell invocation.",
                    evidence=f"{method} {location} with payload {_BROKEN_SYNTAX_PAYLOAD!r} -> "
                    "response contains a shell error signature.",
                    impact="The input reaches a shell command; even without confirmed output, "
                    "this is very likely exploitable for arbitrary command execution.",
                    remediation="Never pass user input to a shell/subprocess call. Use "
                    "language-native APIs that don't invoke a shell.",
                    affected_endpoint=location,
                )

        return None
