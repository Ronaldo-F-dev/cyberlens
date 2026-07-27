"""CSRF protection check: do discovered state-changing (POST) forms include
an anti-CSRF token field — and, when possible, is the missing token actually
exploitable?

Always inspects every discovered POST form structurally (which fields it
has), with zero requests sent — this part runs regardless of
`--active-forms`. For a form with no token field, that's still only a
heuristic ("no field named anything CSRF-token-shaped"), not proof the
form is actually forgeable: some apps validate the `Origin`/`Referer`
header server-side instead of a token field, which a purely passive
inspection can't see either way.

When both `--active-forms` and `--auth-username` are in play, this now
also actively resolves that heuristic for real (non-`inferred` — see
`core/candidates.py` — forms only, since only those have a real
submission endpoint to forge against): submit the form once normally
with the authenticated session (the baseline), then again with a
forged, unmistakably foreign `Origin`/`Referer` header. If the server
accepts both identically, the missing token really is exploitable — an
attacker's page can submit this form using the victim's own session
cookies. If the forged attempt is rejected while the baseline succeeds,
the server evidently checks Origin/Referer as an alternative defense,
and the form is *not* flagged despite lacking a token field. If the
baseline itself doesn't look like a success, the active test is
inconclusive (can't tell what "worked" looks like here) and this falls
back to the passive, heuristic finding — same as when `--active-forms`/
`--auth-username` aren't given at all.
"""

from __future__ import annotations

import hashlib

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.form_interaction import synthetic_value
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_TOKEN_FIELD_MARKERS = (
    "csrf",
    "_token",
    "authenticity_token",
    "nonce",
    "xsrf",
    "requestverificationtoken",
)
# RFC 2606 .invalid - guaranteed to never be a real, resolvable domain, so
# there's no ambiguity that this Origin/Referer is genuinely foreign.
_FORGED_ORIGIN = "https://csrf-poc.cyberlens.invalid"


class CSRFScanner(BaseScanner):
    name = "csrf"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        post_forms = [form for form in ctx.discovered_forms if form.method == "post" and form.fields]

        if not post_forms:
            output.passed_controls.append(
                PassedControl(
                    label="No POST forms found",
                    detail="No state-changing (POST) forms were discovered "
                    "(run the `crawler` module first).",
                    scanner=self.name,
                )
            )
            return output

        unprotected = [form for form in post_forms if not _has_csrf_token(form)]

        if not unprotected:
            output.passed_controls.append(
                PassedControl(
                    label="CSRF tokens present",
                    detail=f"All {len(post_forms)} discovered POST form(s) include a field that "
                    "looks like an anti-CSRF token.",
                    scanner=self.name,
                )
            )
            return output

        can_test_actively = ctx.active_forms and ctx.authenticated
        for form in unprotected:
            if can_test_actively and not form.inferred:
                finding, control = await self._test_active(ctx, form)
                if finding is not None:
                    output.findings.append(finding)
                    continue
                if control is not None:
                    output.passed_controls.append(control)
                    continue
                # else: inconclusive - fall through to the passive finding

            output.findings.append(self._passive_finding(form))

        return output

    async def _test_active(
        self, ctx: ScanContext, form
    ) -> tuple[Finding | None, PassedControl | None]:
        data = {field.name: synthetic_value(field.name, field.type, "csrf-poc") for field in form.fields}

        try:
            baseline = await ctx.client.post(form.action, data=data)
        except httpx.HTTPError:
            return None, None

        if baseline.status_code >= 400:
            return None, None  # can't tell what "accepted" looks like here

        try:
            forged = await ctx.client.post(
                form.action,
                data=data,
                headers={"Origin": _FORGED_ORIGIN, "Referer": f"{_FORGED_ORIGIN}/"},
            )
        except httpx.HTTPError:
            return None, None

        if forged.status_code < 400:
            return self._confirmed_finding(form, baseline, forged), None

        return None, PassedControl(
            label=f"CSRF not exploitable on {form.action}",
            detail="Active test: the server accepts a normal submission but rejects an "
            "otherwise identical one carrying a forged, foreign Origin/Referer - Origin/"
            "Referer validation is evidently enforced server-side despite no token field.",
            scanner=self.name,
        )

    def _confirmed_finding(self, form, baseline: httpx.Response, forged: httpx.Response) -> Finding:
        score = 7.1
        digest = hashlib.sha1(f"{form.page_url}:{form.action}".encode()).hexdigest()[:10]
        return Finding(
            id=f"csrf-confirmed-{digest}",
            title="Cross-Site Request Forgery (CSRF) Confirmed",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
            cvss_score=score,
            cwe="CWE-352",
            description=f"The POST form at {form.page_url} (submits to {form.action}) has no "
            "anti-CSRF token, and accepts a submission carrying a forged, foreign Origin/"
            "Referer header identically to a normal one — using the authenticated session's "
            "own cookies, exactly as a victim's browser would if lured to an attacker's page.",
            evidence=f"Baseline POST -> {baseline.status_code}; forged-Origin POST "
            f"(Origin: {_FORGED_ORIGIN}) -> {forged.status_code} (same outcome class).",
            impact="An attacker can trick an authenticated, logged-in user into unknowingly "
            "submitting this form (e.g. a hidden auto-submitting form on an attacker-"
            "controlled page) — the request succeeds using the victim's own session, with no "
            "interaction beyond visiting the attacker's page.",
            remediation="Add a per-session, per-request anti-CSRF token to this form and "
            "validate it server-side; also set the session cookie's SameSite attribute to "
            "Lax or Strict, and validate the Origin/Referer header as defense in depth.",
            affected_endpoint=form.action,
        )

    def _passive_finding(self, form) -> Finding:
        field_names = ", ".join(f.name for f in form.fields)
        score = 5.4
        digest = hashlib.sha1(f"{form.page_url}:{form.action}".encode()).hexdigest()[:10]
        return Finding(
            id=f"csrf-missing-token-{digest}",
            title="Form Missing CSRF Token (Needs Manual Verification)",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
            cvss_score=score,
            cwe="CWE-352",
            description=f"A POST form at {form.page_url} (submits to {form.action}) "
            "has no field that looks like an anti-CSRF token.",
            evidence=f"Form fields: {field_names or '(none)'}",
            impact="Without a per-session CSRF token, an attacker may be able to "
            "trick an authenticated user's browser into submitting this form "
            "unintentionally (e.g. via a hidden auto-submitting form on an "
            "attacker-controlled page). Heuristic: pass --active-forms with "
            "--auth-username to confirm this for real instead of just inferring it "
            "from the missing field.",
            remediation="Add a per-session, per-request anti-CSRF token to this "
            "form and validate it server-side; also set the session cookie's "
            "SameSite attribute to Lax or Strict as defense in depth.",
            affected_endpoint=form.action,
        )


def _has_csrf_token(form) -> bool:
    return any(marker in field.name.lower() for field in form.fields for marker in _TOKEN_FIELD_MARKERS)
