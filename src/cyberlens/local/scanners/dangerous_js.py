"""Flags dangerous JavaScript/TypeScript function usage in project source."""

from __future__ import annotations

import re

from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.local.base import LocalBaseScanner, LocalScanContext, LocalScannerOutput, iter_text_files

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".vue")

# (id suffix, title, regex, cwe, score, impact)
_DANGEROUS_PATTERNS: list[tuple[str, str, re.Pattern, str, float, str]] = [
    (
        "eval",
        "Use of eval()",
        re.compile(r"\beval\s*\("),
        "CWE-95",
        7.3,
        "eval() executes arbitrary strings as code — if any part of the string is "
        "influenced by user input, it is a direct route to remote code execution.",
    ),
    (
        "new-function",
        "Use of new Function()",
        re.compile(r"\bnew\s+Function\s*\("),
        "CWE-95",
        7.3,
        "new Function() compiles and executes arbitrary code from a string, the same "
        "risk class as eval().",
    ),
    (
        "innerHTML",
        "Direct innerHTML Assignment",
        re.compile(r"\.innerHTML\s*="),
        "CWE-79",
        6.1,
        "Assigning unsanitized content to innerHTML is a common source of DOM-based XSS.",
    ),
    (
        "dangerously-set-inner-html",
        "Use of dangerouslySetInnerHTML",
        re.compile(r"dangerouslySetInnerHTML"),
        "CWE-79",
        6.1,
        "Bypasses React's default escaping — if the value isn't sanitized, it is a "
        "direct route to DOM-based XSS.",
    ),
    (
        "document-write",
        "Use of document.write()",
        re.compile(r"document\.write\s*\("),
        "CWE-79",
        5.4,
        "document.write() with unsanitized input can inject arbitrary markup/scripts "
        "into the page.",
    ),
]

# Handled separately from _DANGEROUS_PATTERNS: matching bare `.exec(`/`.execSync(`
# against every file would false-positive on RegExp.prototype.exec(), a very
# common unrelated JS built-in. Requiring a `child_process` import/require in
# the same file first makes the signal specific to the shell-spawning API.
_CHILD_PROCESS_IMPORT = re.compile(r"""require\(['"]child_process['"]\)|from\s+['"]child_process['"]""")
_CHILD_PROCESS_CALL = re.compile(r"\b(exec|execSync)\s*\(")


class DangerousJSScanner(LocalBaseScanner):
    name = "dangerous_js"

    async def run(self, ctx: LocalScanContext) -> LocalScannerOutput:
        output = LocalScannerOutput()
        found_any = False

        for id_suffix, title, pattern, cwe, score, impact in _DANGEROUS_PATTERNS:
            locations = []
            for path, text in iter_text_files(ctx, suffixes=_JS_SUFFIXES):
                if pattern.search(text):
                    locations.append(_relative(ctx, path))
            if not locations:
                continue

            found_any = True
            output.findings.append(
                Finding(
                    id=f"local-dangerous-js-{id_suffix}",
                    title=f"{title} Found in Source",
                    severity=Severity.MEDIUM if score < 7.0 else Severity.HIGH,
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cvss_score=score,
                    cwe=cwe,
                    description=f"{title} was found in {len(locations)} file(s).",
                    evidence="; ".join(locations[:10]) + (" ..." if len(locations) > 10 else ""),
                    impact=impact,
                    remediation="Review each usage; replace with a safe alternative "
                    "(e.g. textContent instead of innerHTML, execFile/spawn with an argument "
                    "array instead of exec with a shell string, JSON.parse instead of eval).",
                    affected_endpoint=locations[0],
                )
            )

        cp_locations = [
            _relative(ctx, path)
            for path, text in iter_text_files(ctx, suffixes=_JS_SUFFIXES)
            if _CHILD_PROCESS_IMPORT.search(text) and _CHILD_PROCESS_CALL.search(text)
        ]
        if cp_locations:
            found_any = True
            score = 8.6
            output.findings.append(
                Finding(
                    id="local-dangerous-js-child-process-exec",
                    title="Use of child_process.exec()/execSync() Found in Source",
                    severity=Severity.HIGH,
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cvss_score=score,
                    cwe="CWE-78",
                    description=f"child_process exec()/execSync() usage was found in "
                    f"{len(cp_locations)} file(s) that import child_process.",
                    evidence="; ".join(cp_locations[:10]) + (" ..." if len(cp_locations) > 10 else ""),
                    impact="exec()/execSync() run a string through a shell — if any part of the "
                    "command is influenced by user input, it is a direct route to OS command "
                    "injection. (execFile/execFileSync/spawn take an argument array and don't "
                    "invoke a shell.)",
                    remediation="Replace exec()/execSync() with execFile/execFileSync/spawn "
                    "using an argument array, so no shell parses the command string.",
                    affected_endpoint=cp_locations[0],
                )
            )

        if not found_any:
            output.passed_controls.append(
                PassedControl(
                    label="No dangerous JavaScript patterns found",
                    detail="No eval/new Function/innerHTML/document.write/exec-with-shell "
                    "usage found in scanned JS/TS source.",
                    scanner=self.name,
                )
            )

        return output


def _relative(ctx: LocalScanContext, path) -> str:
    try:
        return str(path.relative_to(ctx.root))
    except ValueError:
        return str(path)
