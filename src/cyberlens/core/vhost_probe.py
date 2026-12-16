"""Shared raw-socket helper for probing a specific IP with a specific Host
header and, for HTTPS, the same value as the TLS SNI — used by
`scanners/vhost_discovery.py` (to find hidden vhosts sharing the target's
IP) and `scanners/origin_ip_discovery.py` (to confirm a candidate IP is
really serving the target's site).

No HTTP client exposes a way to choose a TLS SNI value independent of both
the IP connected to and the Host header sent — that combination is exactly
what both of those checks need (a server or load balancer that routes by
SNI, by Host header, or both), so this speaks raw HTTP/1.1 over a
plain or `ssl`-wrapped socket instead. Deliberately minimal: a single
GET, HTTP/1.1 only, no redirect-following, no chunked-transfer decoding
(a chunked body's hex size markers can leak into the loose text
comparisons both callers do, a known, accepted imprecision — same spirit
as this project's other "good enough heuristic" comparisons).
"""

from __future__ import annotations

import asyncio
import socket
import ssl

_TIMEOUT_SECONDS = 8.0
_MAX_RESPONSE_BYTES = 65536


async def fetch_with_host_override(
    ip: str, port: int, scheme: str, host_header: str, path: str = "/"
) -> tuple[int | None, str]:
    """Returns (status_code, body) for `GET {path}` at `ip:port`, with `Host:
    host_header` (and, for https, the same value as the TLS SNI) — or
    (None, "") if the connection/handshake itself failed."""
    return await asyncio.to_thread(_fetch_sync, ip, port, scheme, host_header, path)


def _fetch_sync(ip: str, port: int, scheme: str, host_header: str, path: str) -> tuple[int | None, str]:
    try:
        raw_sock = socket.create_connection((ip, port), timeout=_TIMEOUT_SECONDS)
    except OSError:
        return None, ""

    try:
        sock: socket.socket | ssl.SSLSocket = raw_sock
        if scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(raw_sock, server_hostname=host_header)

        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Connection: close\r\n"
            "User-Agent: CyberLens\r\n"
            "\r\n"
        ).encode()
        sock.sendall(request)

        response = b""
        while len(response) < _MAX_RESPONSE_BYTES:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
    except (OSError, ssl.SSLError):
        return None, ""
    finally:
        raw_sock.close()

    return _parse_response(response)


def _parse_response(raw: bytes) -> tuple[int | None, str]:
    if not raw:
        return None, ""
    head, _, body = raw.partition(b"\r\n\r\n")
    try:
        status_line = head.split(b"\r\n", 1)[0].decode(errors="replace")
        status = int(status_line.split(" ")[1])
    except (IndexError, ValueError):
        status = None
    return status, body.decode(errors="replace")
