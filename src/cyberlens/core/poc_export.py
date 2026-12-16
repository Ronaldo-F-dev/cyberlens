"""Generates a standalone, dependency-free Python reproduction script for a
handful of Confirmed findings whose entire proof is a read-only HTTP
exchange — letting anyone re-verify the finding by running one file,
without installing CyberLens. Inspired by the "PoC standard" in
Exploit-Garbage/Plumb's knowledge base: a single-file, stdlib-only script
whose only required input is the target.

Covers findings whose proof is a read-only HTTP exchange or a single
state-changing POST this script can replay with plain `urllib` — including
a login form submission, when the login itself is a native HTML form
POST. It does NOT drive a real browser: a target whose login/registration
only works via JS (an SPA submitting through fetch/XHR, not a native form
POST — see core/auth.py's own docstring for why CyberLens itself always
uses a real browser for this) will not reproduce here. Every generated
script for such a case says so explicitly, pointing back at the finding's
own `evidence`, which did use a real browser.

Two things are never covered, on purpose:
- `idor`'s sequential-ID finding (CWE-639, reusing the real authenticated
  session's own cookies/token) — reproducing it would mean embedding a
  live credential into a shareable report, a separate risk from "needs a
  browser" that isn't worth taking for a PoC script. Its sibling
  missing-auth finding (CWE-306) needs no session at all, so it IS
  covered.
- `mass_assignment`'s heuristic (response-echo) finding and
  `file_upload`'s non-RCE/heuristic findings — these aren't a clean
  binary "denied vs. granted" exchange to replay, just a signal that
  needs a human to interpret; see their own `evidence` field instead.

Nothing here ever creates a new account, uploads a new file, or otherwise
repeats a side-effecting action the scan already performed once:
`mass_assignment`'s PoC logs in with the account CyberLens already
created during the scan — it never registers a second one.

`vhost_discovery` and `origin_ip_discovery`'s findings aren't a plain
HTTP exchange `urllib` can replay — their whole proof is a specific IP
contacted with a Host header (and TLS SNI) that doesn't match it, which
no stdlib HTTP client lets you choose independently of each other. Their
PoC scripts speak raw HTTP/1.1 over a `socket`/`ssl`-wrapped connection
instead — the exact same technique `core/vhost_probe.py` itself uses,
just inlined so the script needs nothing beyond the standard library.

Every value taken from the scan (URLs, headers, a GraphQL query) is
embedded via `repr()`, never raw string interpolation — it originates
from the target, so it's untrusted, and `repr()` is what keeps it a
harmless string literal in the generated script rather than executable
code.
"""

from __future__ import annotations

from cyberlens.core.models import Finding

_HEADER = '''#!/usr/bin/env python3
"""Standalone reproduction script for a CyberLens finding.

Finding: {title}
Finding id: {finding_id}

No dependencies beyond the Python standard library.
Usage: python3 {script_name}.py
"""

import urllib.error
import urllib.request

'''


def generate_poc(finding: Finding) -> str | None:
    context = finding.poc_context or finding.verify_context
    if not context:
        return None

    if finding.id.startswith("jwt-privilege-escalation-proven-"):
        return _anon_vs_headers_poc(finding, context["url"], context["forged_headers"])
    if finding.id.startswith("bfla-confirmed-"):
        return _anon_only_poc(finding, context["url"])
    if finding.id.startswith("graphql-field-authz-bypass-"):
        return _graphql_poc(finding, context["url"], context["query"])
    if finding.id == "api-version-bola-confirmed":
        return _version_downgrade_poc(finding, context["original_url"], context["alt_url"])
    if finding.id == "file-upload-rce-confirmed":
        return _anon_only_poc(finding, context["url"])
    if finding.id.startswith("broken-access-control-missing-auth-"):
        return _anon_only_poc(finding, context["url"])
    if finding.id.startswith("sqli-auth-bypass-confirmed-"):
        return _form_post_bypass_poc(
            finding,
            context["action"],
            context["field_names"],
            context["payload"],
        )
    if finding.id == "mass-assignment-privilege-escalation-confirmed":
        return _mass_assignment_login_poc(
            finding,
            context["login_action"],
            context["login_fields"],
            context["email"],
            context["password"],
            context["escalation_url"],
        )
    if finding.id.startswith("discovery-exposed-"):
        return _anon_only_poc(finding, context["url"])
    if finding.id == "phone-pii-exposure-confirmed":
        return _anon_only_poc(finding, context["url"])
    if finding.id.startswith("vhost-discovery-"):
        return _vhost_poc(
            finding,
            context["ip"],
            context["port"],
            context["scheme"],
            context["candidate_host"],
        )
    if finding.id.startswith("origin-ip-exposed-"):
        return _origin_ip_poc(
            finding,
            context["candidate_ip"],
            context["hostname"],
            context["port"],
            context["scheme"],
        )
    return None


def _script_header(finding: Finding) -> str:
    return _HEADER.format(
        title=finding.title,
        finding_id=finding.id,
        script_name=f"poc_{finding.id}",
    )


def _fetch_snippet() -> str:
    return '''
def fetch(label, url, headers=None, data=None):
    request = urllib.request.Request(url, headers=headers or {}, data=data)
    try:
        response = urllib.request.urlopen(request, timeout=10)
        body = response.read(1000).decode(errors="replace")
        print(f"[{label}] HTTP {response.status}")
        print(body[:500])
        return response.status, body
    except urllib.error.HTTPError as exc:
        print(f"[{label}] HTTP {exc.code}")
        return exc.code, ""
'''


def _anon_vs_headers_poc(finding: Finding, url: str, forged_headers: dict) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
URL = {url!r}
FORGED_HEADERS = {forged_headers!r}


def main():
    fetch("anonymous, no auth", URL)
    fetch("forged credentials", URL, headers=FORGED_HEADERS)


if __name__ == "__main__":
    main()
"""
    )


def _anon_only_poc(finding: Finding, url: str) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
URL = {url!r}


def main():
    fetch("anonymous, no auth", URL)


if __name__ == "__main__":
    main()
"""
    )


def _graphql_poc(finding: Finding, url: str, query: str) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
import json

URL = {url!r}
QUERY = {query!r}


def main():
    fetch(
        "anonymous GraphQL query",
        URL,
        headers={{"Content-Type": "application/json"}},
        data=json.dumps({{"query": QUERY}}).encode(),
    )


if __name__ == "__main__":
    main()
"""
    )


def _version_downgrade_poc(finding: Finding, original_url: str, alt_url: str) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
ORIGINAL_URL = {original_url!r}
ALT_URL = {alt_url!r}


def main():
    fetch("current version (anonymous, expected denied)", ORIGINAL_URL)
    fetch("alternate version (anonymous, expected granted)", ALT_URL)


if __name__ == "__main__":
    main()
"""
    )


_BROWSER_CAVEAT = (
    "Note: this is a raw HTTP POST, not a real browser. If the target's form is "
    "JS-driven (an SPA submitting via fetch/XHR rather than a native form POST), "
    "this will not reproduce the finding — see its own evidence, which used a real "
    "browser instead."
)


def _form_post_bypass_poc(
    finding: Finding, action: str, field_names: list[str], payload: str
) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
import urllib.parse

ACTION = {action!r}
FIELD_NAMES = {field_names!r}
PAYLOAD = {payload!r}


def main():
    data = urllib.parse.urlencode({{name: PAYLOAD for name in FIELD_NAMES}}).encode()
    fetch("form submission with the bypass payload", ACTION, data=data)
    print()
    print({_BROWSER_CAVEAT!r})


if __name__ == "__main__":
    main()
"""
    )


def _mass_assignment_login_poc(
    finding: Finding,
    login_action: str,
    login_fields: list[dict],
    email: str,
    password: str,
    escalation_url: str,
) -> str:
    login_data = {f["name"]: (password if f["type"] == "password" else email) for f in login_fields}
    note = (
        f"{_BROWSER_CAVEAT} This script logs in with the account CyberLens already "
        "created during the scan — it never registers a new one."
    )
    return (
        _script_header(finding)
        + """
import http.cookiejar
import urllib.parse

"""
        + f"""
LOGIN_ACTION = {login_action!r}
LOGIN_DATA = {login_data!r}
ESCALATION_URL = {escalation_url!r}


def main():
    cookie_jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))

    login_body = urllib.parse.urlencode(LOGIN_DATA).encode()
    try:
        response = opener.open(LOGIN_ACTION, data=login_body, timeout=10)
        print(f"[login] HTTP {{response.status}}")
    except urllib.error.HTTPError as exc:
        print(f"[login] HTTP {{exc.code}}")

    try:
        response = opener.open(ESCALATION_URL, timeout=10)
        body = response.read(1000).decode(errors="replace")
        print(f"[escalation endpoint, now logged in] HTTP {{response.status}}")
        print(body[:500])
    except urllib.error.HTTPError as exc:
        print(f"[escalation endpoint, now logged in] HTTP {{exc.code}}")

    print()
    print({note!r})


if __name__ == "__main__":
    main()
"""
    )


def _raw_socket_fetch_snippet() -> str:
    return '''
def fetch_raw(label, ip, port, scheme, host_header, path="/"):
    sock = socket.create_connection((ip, port), timeout=10)
    try:
        if scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host_header)
        request = (
            f"GET {path} HTTP/1.1\\r\\n"
            f"Host: {host_header}\\r\\n"
            "Connection: close\\r\\n"
            "User-Agent: CyberLens-PoC\\r\\n"
            "\\r\\n"
        ).encode()
        sock.sendall(request)
        response = b""
        while len(response) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
    finally:
        sock.close()
    print(f"[{label}] Host/SNI = {host_header!r} ->")
    print(response.decode(errors="replace")[:600])
    return response
'''


def _vhost_poc(finding: Finding, ip: str, port: int, scheme: str, candidate_host: str) -> str:
    return (
        _script_header(finding)
        + "\nimport socket\nimport ssl\n"
        + _raw_socket_fetch_snippet()
        + f"""
IP = {ip!r}
PORT = {port!r}
SCHEME = {scheme!r}
CANDIDATE_HOST = {candidate_host!r}


def main():
    fetch_raw("candidate hidden vhost", IP, PORT, SCHEME, CANDIDATE_HOST)


if __name__ == "__main__":
    main()
"""
    )


def _origin_ip_poc(finding: Finding, candidate_ip: str, hostname: str, port: int, scheme: str) -> str:
    return (
        _script_header(finding)
        + "\nimport socket\nimport ssl\n"
        + _raw_socket_fetch_snippet()
        + f"""
CANDIDATE_IP = {candidate_ip!r}
HOSTNAME = {hostname!r}
PORT = {port!r}
SCHEME = {scheme!r}


def main():
    fetch_raw("origin IP, bypassing the WAF/CDN", CANDIDATE_IP, PORT, SCHEME, HOSTNAME)


if __name__ == "__main__":
    main()
"""
    )
