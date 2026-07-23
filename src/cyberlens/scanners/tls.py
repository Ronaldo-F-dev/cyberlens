"""TLS/certificate configuration checks: protocol version, cipher, and expiry."""

from __future__ import annotations

import datetime
import socket
import ssl
from urllib.parse import urlparse

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
_EXPIRY_WARNING_DAYS = 30
_WEAK_CIPHER_MARKERS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON", "IDEA")


class TLSScanner(BaseScanner):
    name = "tls"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        parsed = urlparse(ctx.target)
        if parsed.scheme != "https" or not parsed.hostname:
            if parsed.scheme == "http":
                output.findings.append(
                    Finding(
                        id="tls-plaintext-http",
                        title="Target Served Over Plaintext HTTP",
                        severity=severity_from_score(7.4),
                        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        cvss_score=7.4,
                        cwe="CWE-319",
                        description="The target is reachable over unencrypted HTTP.",
                        evidence=f"Target URL scheme is 'http': {ctx.target}",
                        impact="Traffic (including credentials/session tokens) can be "
                        "intercepted or modified in transit by a network attacker.",
                        remediation="Serve the application exclusively over HTTPS and redirect "
                        "all HTTP traffic to HTTPS.",
                        affected_endpoint=ctx.target,
                    )
                )
            return output

        port = parsed.port or 443
        info = _probe_tls(parsed.hostname, port)
        if info is None:
            return output

        ctx.tech_fingerprint["tls_protocol"] = info["protocol"]
        ctx.tech_fingerprint["tls_cipher"] = info["cipher"]

        if info["protocol"] in _WEAK_PROTOCOLS:
            output.findings.append(
                Finding(
                    id="tls-weak-protocol",
                    title=f"Weak TLS Protocol Negotiated ({info['protocol']})",
                    severity=severity_from_score(7.4),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    cvss_score=7.4,
                    cwe="CWE-327",
                    description=f"The server negotiated {info['protocol']}, which is considered "
                    "cryptographically weak or deprecated.",
                    evidence=f"Negotiated protocol: {info['protocol']}",
                    impact="Deprecated protocols are vulnerable to known downgrade and "
                    "cryptographic attacks (e.g. POODLE, BEAST).",
                    remediation="Disable all protocol versions below TLS 1.2 and prefer TLS 1.3.",
                    affected_endpoint=ctx.target,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="TLS protocol",
                    detail=f"{info['protocol']}, cipher {info['cipher']}.",
                    scanner=self.name,
                )
            )

        expiry_finding = _check_expiry(info["not_after"], ctx.target)
        if expiry_finding:
            output.findings.append(expiry_finding)
        else:
            output.passed_controls.append(
                PassedControl(
                    label="Certificate validity",
                    detail=f"Certificate valid until {info['not_after'].isoformat()}.",
                    scanner=self.name,
                )
            )

        cipher_finding = _check_weak_cipher(info["cipher"], ctx.target)
        if cipher_finding:
            output.findings.append(cipher_finding)
        else:
            output.passed_controls.append(
                PassedControl(
                    label="TLS cipher strength",
                    detail=f"Negotiated cipher {info['cipher']} does not match any known-weak "
                    "cipher marker.",
                    scanner=self.name,
                )
            )

        return output


def _probe_tls(hostname: str, port: int) -> dict | None:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                cipher = tls_sock.cipher()
                protocol = tls_sock.version()
    except (OSError, ssl.SSLError):
        return None

    not_after_str = cert.get("notAfter") if cert else None
    not_after = (
        datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
        if not_after_str
        else None
    )

    return {
        "protocol": protocol or "unknown",
        "cipher": cipher[0] if cipher else "unknown",
        "not_after": not_after,
    }


def _check_expiry(not_after: datetime.datetime | None, target: str) -> Finding | None:
    if not_after is None:
        return None

    now = datetime.datetime.now(datetime.timezone.utc)
    days_left = (not_after - now).days

    if days_left < 0:
        score, title = 7.5, "TLS Certificate Expired"
    elif days_left <= _EXPIRY_WARNING_DAYS:
        score, title = 4.3, "TLS Certificate Expiring Soon"
    else:
        return None

    return Finding(
        id="tls-certificate-expiry",
        title=title,
        severity=severity_from_score(score),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"
        if days_left >= 0
        else "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        cvss_score=score,
        cwe="CWE-298",
        description=f"The TLS certificate {'has expired' if days_left < 0 else 'expires soon'} "
        f"(not_after={not_after.isoformat()}).",
        evidence=f"Certificate notAfter: {not_after.isoformat()} ({days_left} days from now)",
        impact="An expired certificate breaks TLS trust and browser warnings may train users "
        "to click through security prompts; upcoming expiry risks an unplanned outage.",
        remediation="Renew the certificate and automate renewal (e.g. via ACME/Let's Encrypt) "
        "well ahead of expiry.",
        affected_endpoint=target,
    )


def _check_weak_cipher(cipher_name: str, target: str) -> Finding | None:
    """Flag the negotiated cipher if its name matches a known-weak algorithm.

    This only inspects what a *modern* default TLS client actually
    negotiated — it does not attempt to force a weak cipher to test
    whether the server would still accept one, since current OpenSSL
    builds have dropped RC4/DES/3DES support entirely (can't even be
    offered in a ClientHello from this environment). That makes this a
    best-effort check: it will only ever fire against a server so
    misconfigured that it steers even a modern client onto a weak
    cipher, not a server that merely *tolerates* weak ciphers from
    legacy clients.
    """
    upper = cipher_name.upper()
    marker = next((m for m in _WEAK_CIPHER_MARKERS if m in upper), None)
    if marker is None:
        return None

    score = 7.4
    return Finding(
        id="tls-weak-cipher",
        title=f"Weak TLS Cipher Negotiated ({cipher_name})",
        severity=severity_from_score(score),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        cvss_score=score,
        cwe="CWE-327",
        description=f"The server negotiated {cipher_name}, which contains the known-weak "
        f"marker '{marker}'.",
        evidence=f"Negotiated cipher: {cipher_name}",
        impact="Weak ciphers are vulnerable to known cryptographic attacks that can recover "
        "plaintext or forge traffic.",
        remediation="Configure the server's cipher suite list to only offer strong, modern "
        "ciphers (AEAD suites such as AES-GCM/ChaCha20-Poly1305) and disable legacy ones.",
        affected_endpoint=target,
    )
