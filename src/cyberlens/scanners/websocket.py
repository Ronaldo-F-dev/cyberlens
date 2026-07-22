"""Socket.IO configuration checks: auth-free handshake, CORS wildcard, version disclosure."""

from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_HANDSHAKE_PATH = "/socket.io/?EIO=4&transport=polling"
_CLIENT_SCRIPT_PATH = "/socket.io/socket.io.js"
_VERSION_RE = re.compile(r"Socket\.IO v?(\d+\.\d+\.\d+)", re.IGNORECASE)
_PROBE_ORIGIN = "https://cyberlens-cors-probe.invalid"


class WebSocketScanner(BaseScanner):
    name = "websocket"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        handshake_url = urljoin(ctx.target, _HANDSHAKE_PATH)
        try:
            response = await ctx.client.get(handshake_url, headers={"Origin": _PROBE_ORIGIN})
        except httpx.HTTPError:
            return output

        if response.status_code != 200 or '"sid"' not in response.text:
            return output

        ctx.discovered_endpoints.add("/socket.io/")

        output.findings.append(
            Finding(
                id="websocket-handshake-no-auth",
                title="Socket.IO Handshake Accepted Without Authentication",
                severity=severity_from_score(6.5),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                cvss_score=6.5,
                cwe="CWE-306",
                description="The Socket.IO server issues a valid session id (sid) during "
                "handshake without requiring an auth token.",
                evidence=f"GET {handshake_url} -> HTTP 200, response contains a 'sid' field.",
                impact="Any client can obtain a connected socket session before proving "
                "identity, expanding the pre-auth attack surface.",
                remediation="Validate an auth token in the Socket.IO connection middleware, "
                "before the handshake completes.",
                affected_endpoint=handshake_url,
            )
        )

        allow_origin = response.headers.get("access-control-allow-origin")
        if allow_origin in ("*", _PROBE_ORIGIN):
            output.findings.append(
                Finding(
                    id="websocket-cors-wildcard",
                    title="Socket.IO CORS Allows Arbitrary Origins",
                    severity=severity_from_score(6.5),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cvss_score=6.5,
                    cwe="CWE-942",
                    description="The Socket.IO handshake reflects/wildcards "
                    "Access-Control-Allow-Origin for an untrusted origin.",
                    evidence=f"Origin: {_PROBE_ORIGIN} => Access-Control-Allow-Origin: {allow_origin}",
                    impact="A malicious web page can force an authenticated victim's browser to "
                    "connect to the WebSocket and send events on their behalf.",
                    remediation="Restrict Socket.IO CORS to an explicit allow-list of trusted "
                    "origins.",
                    affected_endpoint=handshake_url,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="Socket.IO CORS",
                    detail="Handshake does not reflect/wildcard an arbitrary probe origin.",
                    scanner=self.name,
                )
            )

        await self._check_client_script(ctx, output)

        return output

    async def _check_client_script(self, ctx: ScanContext, output: ScannerOutput) -> None:
        url = urljoin(ctx.target, _CLIENT_SCRIPT_PATH)
        try:
            response = await ctx.client.get(url)
        except httpx.HTTPError:
            return
        if response.status_code != 200:
            return

        match = _VERSION_RE.search(response.text)
        version = match.group(1) if match else "unknown"
        ctx.tech_fingerprint["socketio_version"] = version

        output.findings.append(
            Finding(
                id="websocket-client-script-version-disclosure",
                title="Socket.IO Client Script Reveals Version",
                severity=severity_from_score(5.3),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                cvss_score=5.3,
                cwe="CWE-200",
                description=f"{_CLIENT_SCRIPT_PATH} is publicly served and reveals Socket.IO "
                f"version {version}.",
                evidence=f"GET {url} -> HTTP 200, version string '{version}' found in body.",
                impact="Lets an attacker search for and target CVEs specific to this exact "
                "Socket.IO version.",
                remediation="Serve the Socket.IO client bundle from a CDN/static asset without "
                "a predictable version-revealing path, or restrict access in production.",
                affected_endpoint=url,
            )
        )
