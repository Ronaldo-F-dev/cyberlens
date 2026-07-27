"""Local File Inclusion / path traversal testing.

Injects path-traversal payloads into every discovered GET parameter/GET
form field and checks the response for the unmistakable signature of a
successfully-read /etc/passwd — the same "impossible to produce by
accident" disclosure marker `xxe.py` uses for its own local-file-read
confirmation. GET-only, so no `--active-forms` gate needed: consistent
with the sqli/ssti/xss convention that GET requests are safe to test by
default.

Deliberately narrow: a couple of traversal-depth variants (a plain
`../../..` chain, and a doubled `....//` form that survives a naive
"strip ../ once" filter), not an exhaustive evasion suite — mirrors
sqli.py's few-payloads approach rather than a long payload-list scanner.
A URL-encoded (`%2f`) variant was deliberately left out: `inject_param`
percent-encodes whatever value it's given, which would double-encode an
already-encoded payload into something no server decodes back to a
slash. Windows targets aren't specifically probed: the Linux /etc/passwd
signature is overwhelmingly the more common deployment target, and the
technique generalizes the same way if a Windows variant is ever added.
"""

from __future__ import annotations

import hashlib

import httpx

from cyberlens.core.candidates import get_testable_params, inject_param
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 15
_DISCLOSURE_MARKER = "root:x:0:0:"
_PAYLOADS = (
    "../../../../../../../../etc/passwd",
    "....//....//....//....//....//....//....//....//etc/passwd",
)


class LFIScanner(BaseScanner):
    name = "lfi"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        candidates = get_testable_params(ctx)[:_MAX_CANDIDATES]

        for param_name, base_url in candidates:
            finding = await self._test_param(ctx, param_name, base_url)
            if finding:
                output.findings.append(finding)

        if not candidates:
            output.passed_controls.append(
                PassedControl(
                    label="No injectable parameters found",
                    detail="No GET parameters/forms were discovered to test for path traversal.",
                    scanner=self.name,
                )
            )
        elif not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No local file inclusion detected",
                    detail=f"Tested {len(candidates)} GET parameter(s) with path-traversal "
                    "payloads targeting /etc/passwd; none disclosed it.",
                    scanner=self.name,
                )
            )

        return output

    async def _test_param(self, ctx: ScanContext, param_name: str, base_url: str) -> Finding | None:
        for payload in _PAYLOADS:
            url = inject_param(base_url, param_name, payload)
            try:
                response = await ctx.client.get(url)
            except httpx.HTTPError:
                continue
            if _DISCLOSURE_MARKER in response.text:
                return self._finding(param_name, base_url, url)
        return None

    def _finding(self, param_name: str, location: str, url: str) -> Finding:
        score = 8.6
        digest = hashlib.sha1(f"{location}:{param_name}".encode()).hexdigest()[:10]
        return Finding(
            id=f"lfi-confirmed-{digest}",
            title=f"Local File Inclusion / Path Traversal in '{param_name}'",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=score,
            cwe="CWE-22",
            description=f"Injecting a path-traversal payload into '{param_name}' causes the "
            "server to read and return the contents of a local file (/etc/passwd) instead of "
            "the file it was supposed to serve.",
            evidence=f"GET {url} -> response contains {_DISCLOSURE_MARKER!r}.",
            impact="An attacker can read arbitrary files readable by the server process "
            "(source code, configuration, credentials), and depending on the application, "
            "sometimes escalate to remote code execution via log/file poisoning.",
            remediation="Never build a filesystem path directly from user input. Map input to "
            "an allow-list of known-safe file identifiers instead of a raw path, or resolve and "
            "verify the final path stays within the intended base directory before opening it.",
            affected_endpoint=location,
        )
