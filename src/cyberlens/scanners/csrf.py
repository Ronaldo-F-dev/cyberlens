"""CSRF protection check: do discovered state-changing (POST) forms include
an anti-CSRF token field?

This is purely passive/structural — it inspects forms the `crawler` already
found, without submitting anything — because a meaningful *active* CSRF
proof-of-concept (forging a cross-site submission and confirming a server
accepts it without a valid token) requires an authenticated session to
forge against, which this tool doesn't manage (no login/credential flow).
Building that without real session context would just show "requests
without auth get rejected," which proves nothing about CSRF specifically.
Always runs regardless of `--active-forms`, since it never sends a request.
"""

from __future__ import annotations

import hashlib

from cyberlens.core.cvss import severity_from_score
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

        if unprotected:
            for form in unprotected:
                field_names = ", ".join(f.name for f in form.fields)
                score = 5.4
                digest = hashlib.sha1(f"{form.page_url}:{form.action}".encode()).hexdigest()[:10]
                output.findings.append(
                    Finding(
                        id=f"csrf-missing-token-{digest}",
                        title="Form Missing CSRF Token",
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
                        "attacker-controlled page).",
                        remediation="Add a per-session, per-request anti-CSRF token to this "
                        "form and validate it server-side; also set the session cookie's "
                        "SameSite attribute to Lax or Strict as defense in depth.",
                        affected_endpoint=form.action,
                    )
                )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="CSRF tokens present",
                    detail=f"All {len(post_forms)} discovered POST form(s) include a field that "
                    "looks like an anti-CSRF token.",
                    scanner=self.name,
                )
            )

        return output


def _has_csrf_token(form) -> bool:
    return any(marker in field.name.lower() for field in form.fields for marker in _TOKEN_FIELD_MARKERS)
