"""Phone-number PII exposure: looks for a JSON API response returning two
or more distinct phone numbers under an obviously phone-shaped key
(`phone`, `mobile`, `telephone`, `contactNumber`, ...) — a strong, low-noise
signal of a leaked list of customer/user records (an unprotected or
IDOR-style data dump), as opposed to a single published contact number on
a normal "Contact Us" page, which is completely legitimate content and not
a vulnerability at all.

Deliberately does NOT flag:
- A single phone number anywhere, JSON or not. A company's own published
  support line is normal content; flagging it would be a constant, useless
  false positive and the whole reason this isn't a plain regex over every
  HTML page.
- Phone-shaped digit sequences in plain HTML/text in general — order
  numbers, invoice IDs, and dates routinely look like a phone number out of
  context. Only JSON responses are inspected, and only under an explicitly
  phone-ish key, which is a much stronger and more specific signal than a
  bare digit pattern.

Checks `ctx.observed_get_requests` (the real backend API calls a JS-driven
SPA makes, captured during the authenticated crawl — see crawler.py's own
docstring) plus `ctx.discovered_pages`, bounded, for a JSON response; walks
its structure looking for phone-shaped values under a phone-ish key.
Values shown in the evidence are masked with the same `core/patterns.py`
`mask()` helper `secrets.py` uses — the finding is that these numbers
leaked at all, not a verbatim copy of someone's real phone number sitting
in the scan report.

Read-only, GET-only: no `--active-forms` gate needed.
"""

from __future__ import annotations

import re

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.patterns import mask
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_ENDPOINTS_CHECKED = 20
_MAX_DEPTH = 6
_MIN_DISTINCT_NUMBERS = 2

_PHONE_KEY_NAMES = frozenset(
    {
        "phone", "phonenumber", "mobile", "mobilenumber", "telephone", "tel",
        "contactnumber", "cell", "cellphone",
    }
)
_PHONE_VALUE_RE = re.compile(r"^\+?[\d\s().-]{7,20}$")


class PhonePIIExposureScanner(BaseScanner):
    name = "phone_pii_exposure"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        candidates = list(
            dict.fromkeys([*ctx.observed_get_requests, *ctx.discovered_pages])
        )[:_MAX_ENDPOINTS_CHECKED]

        checked = 0
        for url in candidates:
            try:
                response = await ctx.client.get(url)
            except httpx.HTTPError:
                continue
            try:
                data = response.json()
            except ValueError:
                continue
            checked += 1

            found: list[str] = []
            _collect_phone_values(data, found, depth=0)
            distinct = sorted(set(found))
            if len(distinct) >= _MIN_DISTINCT_NUMBERS:
                output.findings.append(self._finding(url, distinct))
                return output

        output.passed_controls.append(
            PassedControl(
                label="No phone-number PII leak detected",
                detail=f"Checked {checked} JSON API response(s) for a list of phone numbers "
                "under a phone-ish key; none returned more than one.",
                scanner=self.name,
            )
        )
        return output

    def _finding(self, url: str, numbers: list[str]) -> Finding:
        score = 7.5
        masked_examples = ", ".join(mask(n) for n in numbers[:3])
        return Finding(
            id="phone-pii-exposure-confirmed",
            title="Phone Number PII Exposed in API Response",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=score,
            cwe="CWE-200",
            description=f"A JSON response from {url} returns {len(numbers)} distinct phone "
            "numbers under a phone-ish field — consistent with a list of customer/user "
            "records exposed without adequate access control.",
            evidence=f"GET {url} -> {len(numbers)} distinct phone number(s), e.g. {masked_examples}",
            impact="Exposed phone numbers enable targeted smishing/vishing and, combined with "
            "other leaked fields, stronger social-engineering/account-takeover attempts "
            "against the affected users.",
            remediation="Require authentication/authorization appropriate to the data before "
            "returning user records, and avoid including raw phone numbers in list-style API "
            "responses where they aren't strictly needed by the client.",
            affected_endpoint=url,
            poc_context={"url": url},
        )


def _collect_phone_values(data: object, found: list[str], depth: int) -> None:
    if depth > _MAX_DEPTH:
        return
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(key, str) and key.lower().replace("_", "") in _PHONE_KEY_NAMES:
                if _looks_like_phone_number(value):
                    found.append(value)
            _collect_phone_values(value, found, depth + 1)
    elif isinstance(data, list):
        for item in data:
            _collect_phone_values(item, found, depth + 1)


def _looks_like_phone_number(value: object) -> bool:
    if not isinstance(value, str):
        return False
    if not _PHONE_VALUE_RE.match(value):
        return False
    digit_count = sum(character.isdigit() for character in value)
    return 7 <= digit_count <= 15
