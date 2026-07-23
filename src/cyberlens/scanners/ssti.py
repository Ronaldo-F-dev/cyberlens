"""Server-Side Template Injection (SSTI) testing.

Injects a canary payload combining the delimiter syntaxes of several
common template engines (Jinja2/Twig `{{ }}`, JSP/OGNL/Freemarker
`${ }`, ERB `<%= %>`, Ruby/JSF `#{ }`) into every GET-based input, all in
a single request per candidate. If the server evaluates any of them,
`7*77` becomes the literal text `539` in the response — a value
distinctive enough that it's very unlikely to appear on its own, and
checked against a baseline to rule out coincidental matches.

Only tests GET-based inputs, same GET-is-always-safe reasoning as
xss.py/sqli.py; POST form fields are tested when `--active-forms` is set.
"""

from __future__ import annotations

import hashlib

import httpx

from cyberlens.core.candidates import get_testable_params, inject_param, post_testable_forms
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 15
_CANARY_PAYLOAD = "{{7*77}}${7*77}<%= 7*77 %>#{7*77}"
_CANARY_RESULT = "539"
_BENIGN_VALUE = "test"


class SSTIScanner(BaseScanner):
    name = "ssti"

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
                    label="No SSTI detected",
                    detail=f"Tested {len(get_candidates)} GET parameter(s) and {len(post_forms)} "
                    "POST form(s) with a template-injection canary; none evaluated it.",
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
        try:
            baseline = await fetch(_BENIGN_VALUE)
            payload_response = await fetch(_CANARY_PAYLOAD)
        except httpx.HTTPError:
            return None

        if _CANARY_RESULT in payload_response.text and _CANARY_RESULT not in baseline.text:
            score = 9.8
            digest = hashlib.sha1(f"{method}:{location}:{param_name}".encode()).hexdigest()[:10]
            return Finding(
                id=f"ssti-confirmed-{digest}",
                title=f"Server-Side Template Injection in '{param_name}'",
                severity=severity_from_score(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score=score,
                cwe="CWE-1336",
                description=f"Injecting a template-expression canary into '{param_name}' "
                "causes it to be evaluated server-side: 7*77 was computed into 539 in the "
                "response instead of being reflected literally.",
                evidence=f"{method} {location} with payload {_CANARY_PAYLOAD!r} -> response "
                f"contains {_CANARY_RESULT!r} (not present in the baseline response).",
                impact="Server-side template injection frequently leads to full remote code "
                "execution, since most template engines expose a path from expression "
                "evaluation to arbitrary code execution.",
                remediation="Never pass user-supplied input into a template's source/expression "
                "context. Use the template engine strictly for rendering variables into a "
                "fixed template, never as a template string built from user input.",
                affected_endpoint=location,
            )

        return None
