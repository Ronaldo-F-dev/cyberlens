"""SQL injection testing: error-based (high confidence), boolean-based blind
(heuristic, flagged as needing manual verification), and a UNION-based
confirmation step that upgrades a boolean-blind hit into deterministic proof
when the underlying query allows it.

Tests every GET-based input always (query parameters, GET forms). POST
form fields are only tested when `ctx.active_forms` is enabled (set via
`--active-forms`), since submitting a form is a real HTTP request that
could trigger a side effect if the form performs a state-changing action.

The UNION-based step only runs for a parameter the boolean-blind heuristic
already flagged — never on every parameter — so its extra requests (ORDER BY
column-count probing, capped at `_MAX_UNION_COLUMNS`, then one UNION SELECT
per candidate column) only add footprint where a hit is already suspected. It
determines the query's column count, then injects a unique marker literal
into each column position in turn until it's reflected verbatim in the
response — real proof the attacker controls what the database returns, not
an inferred side channel. When it succeeds the boolean-blind finding is
replaced by a deterministic one; when it can't confirm (wrong assumptions
about the query shape, output not reflected in the page, etc.) the original
heuristic finding is still reported, unchanged.

Deliberately does not attempt time-based blind SQLi (e.g. SLEEP()/
WAITFOR/pg_sleep payloads): while a standard technique, it means
deliberately loading the target's database for several seconds per
parameter tested, which is a heavier footprint than the rest of this
tool's checks default to. Error-based, boolean-based, and the bounded
UNION-based confirmation above already catch the common cases without
that cost.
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
_MAX_UNION_COLUMNS = 8

_ERROR_PAYLOAD = "'"
_BOOLEAN_TRUE = "' OR '1'='1'-- -"
_BOOLEAN_FALSE = "' OR '1'='2'-- -"
_BENIGN_VALUE = "1"

_SQL_ERROR_SIGNATURES = [
    re.compile(r"sql syntax.*mysql", re.IGNORECASE),
    re.compile(r"warning.*mysql_", re.IGNORECASE),
    re.compile(r"unclosed quotation mark", re.IGNORECASE),
    re.compile(r"quoted string not properly terminated", re.IGNORECASE),
    re.compile(r"pg_query\(\)", re.IGNORECASE),
    re.compile(r"postgresql.*error", re.IGNORECASE),
    re.compile(r"ora-\d{5}", re.IGNORECASE),
    re.compile(r"microsoft ole db provider for sql server", re.IGNORECASE),
    re.compile(r"sqlite3?\.(operationalerror|programmingerror)", re.IGNORECASE),
    re.compile(r"sqlstate\[", re.IGNORECASE),
]


class SQLiScanner(BaseScanner):
    name = "sqli"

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
                    label="No SQL injection detected",
                    detail=f"Tested {len(get_candidates)} GET parameter(s) and {len(post_forms)} "
                    "POST form(s) with error-based and boolean-based blind payloads "
                    "(with a UNION-based confirmation attempt on any boolean-blind hit); "
                    "none indicated injection.",
                    scanner=self.name,
                )
            )

        return output

    async def _test_get_param(self, ctx: ScanContext, param_name: str, base_url: str) -> Finding | None:
        async def fetch(payload: str) -> httpx.Response:
            return await ctx.client.get(inject_param(base_url, param_name, payload))

        location = inject_param(base_url, param_name, "<payload>")
        verify_context = {"kind": "get", "base_url": base_url, "param_name": param_name}
        return await _run_probes(fetch, param_name, location, method="GET", verify_context=verify_context)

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
        return await _run_probes(
            fetch, target_field, form.action, method="POST", verify_context=verify_context
        )

    async def verify(self, ctx: ScanContext, finding: Finding) -> None:
        """Re-runs the boolean-blind true/false/baseline probe on a fresh, independent
        set of requests. Only the boolean-based finding is re-probed here — the
        error-based one is already a deterministic signature match on the response to the
        exact same payload, which the scanner's own docstring already treats as
        high-confidence; the boolean heuristic is the one explicitly flagged as needing a
        second opinion (see _boolean_based_finding's "Needs Manual Verification" title)."""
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


async def _run_probes(
    fetch, param_name: str, location: str, method: str, verify_context: dict
) -> Finding | None:
    try:
        baseline = await fetch(_BENIGN_VALUE)
    except httpx.HTTPError:
        return None

    try:
        error_response = await fetch(_ERROR_PAYLOAD)
    except httpx.HTTPError:
        error_response = None
    if error_response is not None:
        signature = _match_sql_error(error_response.text)
        if signature:
            return _error_based_finding(param_name, location, signature, method)

    try:
        true_response = await fetch(_BOOLEAN_TRUE)
        false_response = await fetch(_BOOLEAN_FALSE)
    except httpx.HTTPError:
        return None

    if _looks_boolean_injectable(baseline, true_response, false_response):
        union_finding = await _confirm_union_based(fetch, param_name, location, method, verify_context)
        if union_finding:
            return union_finding
        return _boolean_based_finding(param_name, location, method, verify_context)

    return None


async def _detect_union_column_count(fetch) -> int | None:
    """Increments an `ORDER BY N` payload until the database errors on a column index
    past the query's actual column count, returning that count (N - 1). Capped at
    `_MAX_UNION_COLUMNS` — if no error shows up by then, returns None rather than
    guessing (e.g. this DB/driver doesn't error on an out-of-range ORDER BY the way
    MySQL/PostgreSQL/MSSQL/SQLite typically do, or the query has more columns than the
    cap covers)."""
    for n in range(1, _MAX_UNION_COLUMNS + 1):
        try:
            response = await fetch(f"' ORDER BY {n}-- -")
        except httpx.HTTPError:
            return None
        if _match_sql_error(response.text):
            return n - 1 if n > 1 else None
    return None


async def _confirm_union_based(
    fetch, param_name: str, location: str, method: str, verify_context: dict
) -> Finding | None:
    """Only called once the boolean-blind heuristic already flagged `param_name` — see
    this module's docstring for why the extra requests below are bounded to that case.
    Injects a unique marker literal into each column position of a UNION SELECT in turn
    until it's reflected verbatim in the response, which is deterministic proof (not a
    side-channel inference) that the attacker controls the query's output."""
    column_count = await _detect_union_column_count(fetch)
    if not column_count:
        return None

    marker = f"cl{hashlib.sha1(f'{method}:{location}:{param_name}'.encode()).hexdigest()[:8]}"
    for position in range(column_count):
        columns = ["NULL"] * column_count
        columns[position] = f"'{marker}'"
        payload = f"' UNION SELECT {','.join(columns)}-- -"
        try:
            response = await fetch(payload)
        except httpx.HTTPError:
            continue
        if marker in response.text:
            exploit_context = {**verify_context, "column_count": column_count, "position": position + 1}
            return _union_based_finding(
                param_name, location, method, column_count, position + 1, marker, exploit_context
            )

    return None


def _match_sql_error(body: str) -> str | None:
    for pattern in _SQL_ERROR_SIGNATURES:
        match = pattern.search(body)
        if match:
            return match.group(0)
    return None


def _looks_boolean_injectable(
    baseline: httpx.Response, true_response: httpx.Response, false_response: httpx.Response
) -> bool:
    """Heuristic: the always-true condition should look like the baseline
    (normal/unfiltered data), while the always-false condition should look
    different (e.g. an empty-results page) — the classic sign of boolean-
    based blind SQL injection."""
    if true_response.status_code != false_response.status_code:
        return True

    true_len = len(true_response.content)
    false_len = len(false_response.content)
    baseline_len = len(baseline.content)

    if abs(true_len - false_len) <= _LENGTH_TOLERANCE_BYTES:
        return False

    return abs(true_len - baseline_len) < abs(false_len - baseline_len)


def _error_based_finding(param_name: str, location: str, signature: str, method: str) -> Finding:
    score = 9.8
    return Finding(
        id=f"sqli-error-based-{hashlib.sha1(f'{method}:{location}:{param_name}'.encode()).hexdigest()[:10]}",
        title=f"SQL Injection (Error-Based) in '{param_name}'",
        severity=severity_from_score(score),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_score=score,
        cwe="CWE-89",
        description=f"Injecting a single quote into '{param_name}' triggers a database error "
        "message reflected in the response, confirming the input reaches a SQL query "
        "unsanitized.",
        evidence=f"{method} {location} with payload {_ERROR_PAYLOAD!r} -> database error "
        f"signature matched: {signature!r}",
        impact="An attacker can manipulate the SQL query to read, modify, or delete arbitrary "
        "data, and in some configurations achieve remote code execution via the database.",
        remediation="Use parameterized queries/prepared statements exclusively; never "
        "concatenate user input into SQL strings. Disable verbose database error output in "
        "production.",
        affected_endpoint=location,
    )


def _union_based_finding(
    param_name: str,
    location: str,
    method: str,
    column_count: int,
    position: int,
    marker: str,
    exploit_context: dict,
) -> Finding:
    score = 9.8
    return Finding(
        id=f"sqli-union-based-{hashlib.sha1(f'{method}:{location}:{param_name}'.encode()).hexdigest()[:10]}",
        exploit_context=exploit_context,
        title=f"SQL Injection (UNION-Based, Data Exfiltration Confirmed) in '{param_name}'",
        severity=severity_from_score(score),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_score=score,
        cwe="CWE-89",
        description=f"Appending a UNION SELECT to '{param_name}' (the query has "
        f"{column_count} column(s)) injects an arbitrary literal value into column "
        f"{position} of the page's own output — proof the attacker fully controls what "
        "the database returns, not just that the query is malformed.",
        evidence=f"{method} {location}: ORDER BY probing found {column_count} column(s); "
        f"a UNION SELECT with marker {marker!r} placed in column {position} was reflected "
        "verbatim in the response body.",
        impact="An attacker can read arbitrary data from any table the database user can "
        "access (not just the query's own table/columns) by substituting their own SELECT "
        "into the UNION — the strongest form of SQL injection, confirmed here with a "
        "literal proof payload rather than inferred from a side channel.",
        remediation="Use parameterized queries/prepared statements exclusively; never "
        "concatenate user input into SQL strings. Disable verbose database error output in "
        "production.",
        affected_endpoint=location,
    )


def _boolean_based_finding(param_name: str, location: str, method: str, verify_context: dict) -> Finding:
    score = 7.5
    return Finding(
        id=f"sqli-boolean-blind-{hashlib.sha1(f'{method}:{location}:{param_name}'.encode()).hexdigest()[:10]}",
        verify_context=verify_context,
        title=f"Possible Blind SQL Injection in '{param_name}' (Needs Manual Verification)",
        severity=severity_from_score(score),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_score=score,
        cwe="CWE-89",
        description=f"Injecting always-true vs. always-false boolean SQL conditions into "
        f"'{param_name}' produces meaningfully different responses — a heuristic signal of "
        "blind SQL injection, not a certainty.",
        evidence=f"{method} {location}: true-condition ({_BOOLEAN_TRUE!r}) and false-condition "
        f"({_BOOLEAN_FALSE!r}) payloads produced different response sizes/status codes.",
        impact="If confirmed, an attacker can extract data bit-by-bit via blind SQL injection "
        "even without visible error messages.",
        remediation="Use parameterized queries/prepared statements exclusively. Manually verify "
        "this finding before remediation — boolean-based heuristics can false-positive on "
        "naturally dynamic pages.",
        affected_endpoint=location,
    )
