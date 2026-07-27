"""Minimal WHOIS client — just enough to answer "who registered this domain,
and through which registrar", without a bundled dependency. Consistent with
how `infra_exposure.py` implements the MySQL/Postgres handshakes directly
rather than pulling in a DB client library — WHOIS (RFC 3912) is an equally
trivial line-based protocol: connect to TCP port 43, send the query line,
read the text response until the server closes the connection.

There is no common schema for the reply — every registry's WHOIS server
formats its own record — so this follows the standard *referral* model most
TLDs use instead of hardcoding a server per TLD:

1. Query the IANA root server for the TLD itself, which replies with a
   `whois:` line (occasionally `refer:`) pointing at that TLD's registry
   WHOIS server.
2. Query the registry server for the full domain. For "thin" registries
   (e.g. Verisign for .com/.net, which only track which registrar sold the
   domain, not who owns it), this reply itself contains a
   `Registrar WHOIS Server:` referral to the actual registrar's own server,
   which usually carries the registrant details — queried as a third hop
   when present.
3. Extract just the registrar and registrant/owner via a best-effort set of
   known field-name patterns.

Most gTLD registrations show a redacted/proxied owner rather than a real
name or organization — a GDPR/ICANN privacy default since 2018, not a
failure of this parser — so an empty `owner` is the common case, not the
exception.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Awaitable, Callable

Connector = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]

_IANA_WHOIS_HOST = "whois.iana.org"
_WHOIS_PORT = 43
_TIMEOUT_SECONDS = 10.0
_MAX_RESPONSE_BYTES = 200_000

_REFERRAL_RE = re.compile(r"^\s*(?:whois|refer):\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_REGISTRAR_WHOIS_SERVER_RE = re.compile(r"^\s*Registrar WHOIS Server:\s*(\S+)", re.IGNORECASE | re.MULTILINE)

_REGISTRAR_PATTERNS = [
    re.compile(r"^\s*Registrar Name:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*Sponsoring Registrar:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*Registrar:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
]
_OWNER_PATTERNS = [
    re.compile(r"^\s*Registrant Organization:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*Registrant Name:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*Registrant:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*Organisation:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*Owner Name:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*holder-c:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
]
# Values a registry sends *instead* of a real name when the field is
# deliberately empty/redacted — not worth surfacing as if they were data.
_EMPTY_VALUE_MARKERS = frozenset(
    {"", "n/a", "not disclosed", "redacted for privacy", "data protected", "data redacted"}
)


@dataclass
class WhoisSummary:
    domain: str
    registrar: str | None
    owner: str | None
    whois_server: str | None
    raw: str


async def _query(host: str, query: str, connector: Connector | None = None) -> str:
    open_connection = connector or asyncio.open_connection
    reader, writer = await asyncio.wait_for(open_connection(host, _WHOIS_PORT), timeout=_TIMEOUT_SECONDS)
    try:
        writer.write((query + "\r\n").encode())
        await writer.drain()
        # A WHOIS server closes the connection once it's done (RFC 3912) -
        # read(n) with a positive n only tries for n bytes and may return
        # earlier with just one partial TCP segment, so a single call can
        # silently truncate a multi-packet response. Loop until EOF (an
        # empty chunk) instead, which is what actually marks "done".
        chunks: list[bytes] = []
        total = 0
        while total < _MAX_RESPONSE_BYTES:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=_TIMEOUT_SECONDS)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks).decode(errors="replace")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _first_match(patterns: list[re.Pattern], text: str) -> str | None:
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            value = match.group(1).strip()
            if value.lower() not in _EMPTY_VALUE_MARKERS:
                return value
    return None


async def lookup_domain(domain: str, connector: Connector | None = None) -> WhoisSummary:
    """Best-effort WHOIS lookup. Never raises for a domain with no WHOIS
    referral (e.g. an unsupported/unknown TLD) — returns a summary with
    every field `None` instead, since that's a normal, expected outcome,
    not an error. Network/protocol failures (timeout, connection refused)
    do propagate, since those the caller should actually know about.
    """
    domain = domain.strip().lower().rstrip(".")
    tld = domain.rsplit(".", 1)[-1]

    iana_response = await _query(_IANA_WHOIS_HOST, tld, connector=connector)
    referral_match = _REFERRAL_RE.search(iana_response)
    if not referral_match:
        return WhoisSummary(domain=domain, registrar=None, owner=None, whois_server=None, raw=iana_response)

    registry_host = referral_match.group(1)
    registry_response = await _query(registry_host, domain, connector=connector)

    full_response = registry_response
    server_match = _REGISTRAR_WHOIS_SERVER_RE.search(registry_response)
    if server_match and server_match.group(1).lower() != registry_host.lower():
        try:
            registrar_response = await _query(server_match.group(1), domain, connector=connector)
            full_response = registrar_response + "\n" + registry_response
        except Exception:
            pass  # thin-registry referral failing shouldn't lose what we already have

    return WhoisSummary(
        domain=domain,
        registrar=_first_match(_REGISTRAR_PATTERNS, full_response),
        owner=_first_match(_OWNER_PATTERNS, full_response),
        whois_server=registry_host,
        raw=full_response,
    )
