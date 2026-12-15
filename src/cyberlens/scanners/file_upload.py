"""Unrestricted file upload testing: uploads a file through a discovered
form's own file-input field, using a dangerous server-side extension
(`.php`) with a spoofed image Content-Type — the single most common
real-world bypass (client/server code trusting the declared Content-Type
or filename, not the file's actual content) — and checks what happens to
the file afterward.

The uploaded file's content is never more than a short, harmless marker:
`<?php echo "CYBERLENS_UPLOAD_PROOF_<run_id>"; ?>`. Two outcomes:

1. **Confirmed (RCE)**: the server interprets the file — fetching it
   returns the *plain* marker text, not the raw PHP source — meaning
   arbitrary PHP ran. This never runs an actual payload beyond echoing a
   static string: no file read/write, no command execution, no network
   callback.
2. **Unrestricted upload, not executed**: the file was accepted and is
   reachable, but returns its own raw source unexecuted — no extension
   validation, but no code-execution proof either (still CWE-434: an
   attacker-controlled file reachable at a predictable URL is itself a
   risk — stored XSS via an uploaded `.html`/`.svg`, or simply hosting
   arbitrary content on the target's own origin).

Where the resulting file actually lives is found two ways: scraping the
post-upload page for a link/image whose URL contains the uploaded
filename (common: an upload confirmation page links straight to it), and
failing that, a short, bounded list of common upload-path conventions
(`/uploads/<filename>`, `/files/<filename>`, ...).

Deliberately narrow like account_creation.py/mass_assignment.py: at most
one upload attempt against at most one candidate form. Requires
`--active-forms`, same as every other scanner that submits POST forms.
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import urljoin

from playwright.async_api import async_playwright

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.form_interaction import (
    field_selector,
    find_submit_control,
    looks_successful,
    synthetic_value,
)
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_NAV_TIMEOUT_MS = 25_000
_ACTION_TIMEOUT_MS = 3_000
_SUBMIT_SETTLE_TIMEOUT_MS = 5_000

_UPLOAD_SUCCESS_MARKERS = (
    "uploaded", "upload successful", "uploadé", "téléversé", "file saved",
    "fichier enregistré", "success",
)
_UPLOAD_ERROR_MARKERS = (
    "invalid file", "not allowed", "file type", "type de fichier", "non autorisé",
    "error", "erreur", "too large", "trop volumineux",
)
_LINK_RE_TEMPLATE = r'(?:href|src)=["\']([^"\']*{filename}[^"\']*)["\']'
_UPLOAD_PATH_CONVENTIONS = (
    "/uploads/{filename}",
    "/upload/{filename}",
    "/files/{filename}",
    "/media/{filename}",
    "/static/uploads/{filename}",
    "/assets/uploads/{filename}",
)


class FileUploadScanner(BaseScanner):
    name = "file_upload"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        candidate = next(
            (f for f in ctx.discovered_forms if any(field.type == "file" for field in f.fields)),
            None,
        )
        if candidate is None:
            output.passed_controls.append(
                PassedControl(
                    label="No file-upload form discovered",
                    detail="No form with a file-type input was found among the crawled pages.",
                    scanner=self.name,
                )
            )
            return output

        if not ctx.active_forms:
            output.passed_controls.append(
                PassedControl(
                    label="File-upload form found; upload not tested",
                    detail=f"A candidate file-upload form was found at {candidate.page_url}, "
                    "but --active-forms was not enabled, so no upload attempt was made.",
                    scanner=self.name,
                )
            )
            return output

        try:
            async with async_playwright() as pw:
                try:
                    browser = await pw.chromium.launch(headless=True)
                except Exception as exc:
                    output.passed_controls.append(
                        PassedControl(
                            label="File upload attempt skipped (no browser available)",
                            detail=f"A candidate file-upload form was found at "
                            f"{candidate.page_url}, but no Playwright browser could be "
                            f"launched: {exc}",
                            scanner=self.name,
                        )
                    )
                    return output

                try:
                    finding, control = await self._attempt(browser, candidate)
                finally:
                    await browser.close()
        except Exception as exc:
            output.passed_controls.append(
                PassedControl(
                    label="File upload attempt failed",
                    detail=f"Interacting with {candidate.page_url} raised an unexpected "
                    f"error: {exc!r}",
                    scanner=self.name,
                )
            )
            return output

        if finding is not None:
            output.findings.append(finding)
        else:
            output.passed_controls.append(control)
        return output

    async def _attempt(self, browser, candidate) -> tuple[Finding | None, PassedControl | None]:
        context = await browser.new_context(ignore_https_errors=True)
        try:
            page = await context.new_page()
            await page.goto(candidate.page_url, timeout=_NAV_TIMEOUT_MS, wait_until="load")

            run_id = uuid.uuid4().hex[:10]
            marker = f"CYBERLENS_UPLOAD_PROOF_{run_id}"
            filename = f"cyberlens-test-{run_id}.php"
            payload_source = f'<?php echo "{marker}"; ?>'

            filled_any = False
            for field in candidate.fields:
                locator = page.locator(field_selector(field)).first
                try:
                    if await locator.count() == 0:
                        continue
                    if field.type == "file":
                        await locator.set_input_files(
                            {
                                "name": filename,
                                "mimeType": "image/jpeg",
                                "buffer": payload_source.encode(),
                            },
                            timeout=_ACTION_TIMEOUT_MS,
                        )
                    else:
                        value = synthetic_value(field.name, field.type, run_id)
                        if field.type in ("checkbox", "radio"):
                            await locator.check(timeout=_ACTION_TIMEOUT_MS)
                        else:
                            await locator.fill(value, timeout=_ACTION_TIMEOUT_MS)
                    filled_any = True
                except Exception:
                    continue

            if not filled_any:
                return None, PassedControl(
                    label="File upload attempt did not appear to succeed",
                    detail=f"None of the {len(candidate.fields)} detected field(s) on "
                    f"{candidate.page_url} could be filled in.",
                    scanner=self.name,
                )

            submit = await find_submit_control(page)
            if submit is None:
                return None, PassedControl(
                    label="File upload attempt did not appear to succeed",
                    detail=f"No submit-like button was found on {candidate.page_url}.",
                    scanner=self.name,
                )

            original_url = page.url
            try:
                await submit.click(timeout=_ACTION_TIMEOUT_MS)
            except Exception:
                pass
            try:
                await page.wait_for_load_state("networkidle", timeout=_SUBMIT_SETTLE_TIMEOUT_MS)
            except Exception:
                pass

            final_html = await page.content()
            final_url = page.url

            if not looks_successful(
                final_html, final_url, original_url, _UPLOAD_ERROR_MARKERS, _UPLOAD_SUCCESS_MARKERS
            ):
                return None, PassedControl(
                    label="File upload attempt did not appear to succeed",
                    detail=f"Submitted a {filename} file to the form at {candidate.page_url}; "
                    "the result did not match upload-success indicators.",
                    scanner=self.name,
                )

            candidate_urls = _candidate_file_urls(final_html, candidate.page_url, filename)

            for url in candidate_urls:
                try:
                    response = await context.request.get(url, timeout=_ACTION_TIMEOUT_MS * 2)
                except Exception:
                    continue
                if response.status != 200:
                    continue
                try:
                    body = await response.text()
                except Exception:
                    continue

                if marker in body and "<?php" not in body:
                    return self._rce_finding(candidate, url, marker), None
                if marker in body and "<?php" in body:
                    return self._unrestricted_finding(candidate, url), None

            return self._heuristic_finding(candidate, filename), None
        finally:
            await context.close()

    def _rce_finding(self, candidate, url: str, marker: str) -> Finding:
        score = 10.0
        return Finding(
            id="file-upload-rce-confirmed",
            title="Unrestricted File Upload Leads to Remote Code Execution (Confirmed)",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            cvss_score=score,
            cwe="CWE-434",
            description=f"The file-upload form at {candidate.page_url} accepted a `.php` file "
            "disguised with an `image/jpeg` Content-Type, and the server executed it: "
            f"fetching the uploaded file at {url} returned the plain output of the PHP code "
            "it contained, not the raw source.",
            evidence=f"Uploaded a file containing `{marker}`-echoing PHP to "
            f"{candidate.page_url}; GET {url} -> response body contained `{marker}` with no "
            "`<?php` tag, meaning the code executed server-side.",
            impact="An attacker can execute arbitrary PHP (and therefore arbitrary code, "
            "subject to the web server's own permissions) on the server — complete "
            "application and, often, host compromise.",
            remediation="Validate uploaded file content (not just extension or declared "
            "Content-Type) against an allow-list of real file signatures; store uploads "
            "outside the webroot, or serve them from a location/config that never executes "
            "scripts, with a randomized filename unrelated to the one supplied.",
            affected_endpoint=url,
            poc_context={"url": url},
        )

    def _unrestricted_finding(self, candidate, url: str) -> Finding:
        score = 6.5
        return Finding(
            id="file-upload-unrestricted-type",
            title="Unrestricted File Upload (No Execution Confirmed)",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
            cvss_score=score,
            cwe="CWE-434",
            description=f"The file-upload form at {candidate.page_url} accepted a `.php` file "
            "disguised with an `image/jpeg` Content-Type, and it's reachable afterward at "
            f"{url} — but the server returned it as plain text/source rather than executing "
            "it.",
            evidence=f"Uploaded a `.php` file to {candidate.page_url}; GET {url} -> the raw "
            "file content, unexecuted.",
            impact="No extension/content-type validation exists on this upload. Even without "
            "server-side code execution, an attacker-controlled file reachable at a "
            "predictable URL on this origin enables stored XSS (via an uploaded HTML/SVG "
            "file) or hosting arbitrary content.",
            remediation="Validate uploaded file content against an allow-list of real file "
            "signatures, and serve uploads from a location/config that never executes "
            "scripts.",
            affected_endpoint=url,
        )

    def _heuristic_finding(self, candidate, filename: str) -> Finding:
        score = 4.3
        return Finding(
            id="file-upload-accepted-dangerous-extension",
            title="Dangerous File Extension Accepted at Upload (Needs Manual Verification)",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            cvss_score=score,
            cwe="CWE-434",
            description=f"The file-upload form at {candidate.page_url} accepted a `.php` file "
            "disguised with an `image/jpeg` Content-Type without rejecting it, but this tool "
            "could not locate where the resulting file is served from.",
            evidence=f"Uploaded {filename} to {candidate.page_url}; the submission looked "
            "successful, but neither the resulting page nor common upload-path conventions "
            "revealed a reachable copy of it.",
            impact="If the uploaded file is stored somewhere reachable and executable, this "
            "is remote code execution. Manually locate where uploads are served from to "
            "confirm.",
            remediation="Validate uploaded file content against an allow-list of real file "
            "signatures, and serve uploads from a location/config that never executes "
            "scripts.",
            affected_endpoint=candidate.page_url,
        )


def _candidate_file_urls(final_html: str, page_url: str, filename: str) -> list[str]:
    urls: list[str] = []
    pattern = re.compile(_LINK_RE_TEMPLATE.format(filename=re.escape(filename)))
    for match in pattern.finditer(final_html):
        urls.append(urljoin(page_url, match.group(1)))

    for template in _UPLOAD_PATH_CONVENTIONS:
        urls.append(urljoin(page_url, template.format(filename=filename)))

    return urls
