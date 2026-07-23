"""LDAP injection testing (error-signature based).

Injects payloads designed to break out of an LDAP search filter
(unbalanced parentheses / wildcard/OR injection) and checks for
LDAP-specific error signatures in the response. Only tests GET-based
inputs always; POST form fields require `--active-forms`.

Deliberately does not attempt a boolean-blind differential test like
sqli.py/nosql_injection.py: LDAP filter injection's behavioral signal
(e.g. authentication bypass) is highly application-specific and a
generic differential probe here would be far more false-positive-prone
than for SQL/NoSQL, where a fixed "true vs false" condition reliably
changes result-set size.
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
_ERROR_PAYLOAD = "*)(uid=*))(|(uid=*"

_LDAP_ERROR_SIGNATURES = [
    re.compile(r"LDAPException", re.IGNORECASE),
    re.compile(r"javax\.naming\.(NamingException|directory)", re.IGNORECASE),
    re.compile(r"invalid DN syntax", re.IGNORECASE),
    re.compile(r"LDAP: error code \d+", re.IGNORECASE),
    re.compile(r"supplied argument is not a valid ldap", re.IGNORECASE),
    re.compile(r"System\.DirectoryServices", re.IGNORECASE),
]


class LDAPInjectionScanner(BaseScanner):
    name = "ldap_injection"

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
                    label="No LDAP injection detected",
                    detail=f"Tested {len(get_candidates)} GET parameter(s) and {len(post_forms)} "
                    "POST form(s) with an LDAP filter-injection payload; none showed an LDAP "
                    "error signature.",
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
            response = await fetch(_ERROR_PAYLOAD)
        except httpx.HTTPError:
            return None

        for pattern in _LDAP_ERROR_SIGNATURES:
            match = pattern.search(response.text)
            if match:
                score = 8.6
                digest = hashlib.sha1(f"{method}:{location}:{param_name}".encode()).hexdigest()[:10]
                return Finding(
                    id=f"ldap-injection-{digest}",
                    title=f"LDAP Injection in '{param_name}'",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    cvss_score=score,
                    cwe="CWE-90",
                    description=f"Injecting an LDAP filter-breaking payload into '{param_name}' "
                    "triggers an LDAP-specific error reflected in the response, confirming the "
                    "input reaches an LDAP search filter unsanitized.",
                    evidence=f"{method} {location} with payload {_ERROR_PAYLOAD!r} -> LDAP "
                    f"error signature matched: {match.group(0)!r}",
                    impact="An attacker can manipulate the LDAP filter to bypass authentication "
                    "or enumerate/read directory entries beyond what the application intends.",
                    remediation="Escape LDAP special characters in user input before building "
                    "filters (RFC 4515), or use a library that constructs filters "
                    "programmatically instead of by string concatenation.",
                    affected_endpoint=location,
                )

        return None
