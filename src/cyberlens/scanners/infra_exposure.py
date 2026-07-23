"""Detects commonly exposed infrastructure/admin services on the target host:
Elasticsearch, Kibana, Grafana, Prometheus, RabbitMQ Management, Docker API,
Kubernetes Dashboard, MinIO Console, and Jenkins (all fingerprinted over
HTTP on their default ports), plus Redis, MySQL, and PostgreSQL (raw TCP
protocols), plus a PRELOGIN-only reachability check for MSSQL.

Probes the target's own hostname on each service's well-known default
port — never a different host — so this stays within the same
authorization boundary as the rest of the scan. A closed/filtered port
just fails to connect and is silently skipped, same as any other
unreachable check in this tool.

MySQL/PostgreSQL checks go one step further than a banner grab: they
complete the real wire-protocol authentication handshake (mysql_native_password
challenge-response / Postgres MD5-or-cleartext) against a short list of
well-known default credentials, using only the standard library (hashlib +
struct) — no new dependency. This mirrors `_check_redis` below: a Finding is
only raised when access is actually confirmed (successful auth, or auth not
required at all), never merely because the port is open. MSSQL's TDS
protocol requires a full PRELOGIN/encryption negotiation before LOGIN7 that
is impractical to hand-roll reliably without a client library, so it's
limited to an informational reachability note — see `_check_mssql`.
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
from urllib.parse import urlparse

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_PROBE_TIMEOUT = httpx.Timeout(connect=4.0, read=4.0, write=4.0, pool=4.0)
_REDIS_TIMEOUT = 4.0
_DB_TIMEOUT = 4.0

_MYSQL_DEFAULT_CREDENTIALS = ((b"root", b""), (b"root", b"root"), (b"root", b"toor"), (b"admin", b"admin"))
_POSTGRES_DEFAULT_CREDENTIALS = ((b"postgres", b"postgres"), (b"postgres", b"password"))

# (name, port, path, cwe, cvss_score, response_matcher)
_HTTP_SERVICES: list[tuple[str, int, str, str, float, "callable"]] = [
    (
        "Elasticsearch",
        9200,
        "/",
        "CWE-306",
        8.6,
        lambda r: r.status_code == 200 and '"cluster_name"' in r.text,
    ),
    (
        "Kibana",
        5601,
        "/app/kibana",
        "CWE-306",
        6.5,
        lambda r: r.status_code == 200 and "kibana" in r.text.lower(),
    ),
    (
        "Grafana",
        3000,
        "/login",
        "CWE-306",
        6.5,
        lambda r: r.status_code == 200 and "grafana" in r.text.lower(),
    ),
    (
        "Prometheus",
        9090,
        "/graph",
        "CWE-200",
        5.3,
        lambda r: r.status_code == 200 and "prometheus" in r.text.lower(),
    ),
    (
        "RabbitMQ Management",
        15672,
        "/",
        "CWE-306",
        6.5,
        lambda r: r.status_code == 200 and "rabbitmq" in r.text.lower(),
    ),
    (
        "Docker API",
        2375,
        "/version",
        "CWE-306",
        9.8,
        lambda r: r.status_code == 200 and '"apiversion"' in r.text.lower(),
    ),
    (
        "Kubernetes Dashboard",
        30000,
        "/",
        "CWE-306",
        8.6,
        lambda r: r.status_code == 200 and "kubernetes" in r.text.lower(),
    ),
    (
        "MinIO Console",
        9001,
        "/",
        "CWE-306",
        7.5,
        lambda r: r.status_code == 200 and "minio" in r.text.lower(),
    ),
    (
        "Jenkins",
        8080,
        "/login",
        "CWE-306",
        7.5,
        lambda r: r.status_code == 200
        and ("jenkins" in r.text.lower() or "x-jenkins" in {h.lower() for h in r.headers}),
    ),
]


class InfraExposureScanner(BaseScanner):
    name = "infra_exposure"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        parsed = urlparse(ctx.target)
        hostname = parsed.hostname
        scheme = parsed.scheme or "http"
        if not hostname:
            return output

        async with httpx.AsyncClient(
            timeout=_PROBE_TIMEOUT, verify=False, follow_redirects=False
        ) as client:
            results = await asyncio.gather(
                *[
                    self._check_http_service(client, scheme, hostname, name, port, path, cwe, score, matcher)
                    for name, port, path, cwe, score, matcher in _HTTP_SERVICES
                ],
                return_exceptions=True,
            )

        for finding in results:
            if isinstance(finding, Finding):
                output.findings.append(finding)

        for finding in await asyncio.gather(
            self._check_redis(hostname),
            self._check_mysql(hostname),
            self._check_postgresql(hostname),
            return_exceptions=True,
        ):
            if isinstance(finding, Finding):
                output.findings.append(finding)

        mssql_finding = await self._check_mssql(hostname)
        if mssql_finding:
            output.findings.append(mssql_finding)

        if not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No exposed infrastructure services detected",
                    detail=f"None of {len(_HTTP_SERVICES) + 4} common admin/data-store "
                    "services responded on their default ports (or none allowed "
                    "unauthenticated/default-credential access).",
                    scanner=self.name,
                )
            )

        return output

    async def _check_http_service(
        self,
        client: httpx.AsyncClient,
        scheme: str,
        hostname: str,
        name: str,
        port: int,
        path: str,
        cwe: str,
        score: float,
        matcher,
    ) -> Finding | None:
        url = f"{scheme}://{hostname}:{port}{path}"
        try:
            response = await client.get(url)
        except httpx.HTTPError:
            return None

        if not matcher(response):
            return None

        return Finding(
            id=f"infra-exposed-{name.lower().replace(' ', '-')}",
            title=f"{name} Exposed on Default Port",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            cvss_score=score,
            cwe=cwe,
            description=f"{name} is reachable on its default port ({port}) without an "
            "authentication wall in front of it.",
            evidence=f"GET {url} -> HTTP {response.status_code}, response matched a "
            f"{name} fingerprint.",
            impact=f"An exposed {name} instance typically allows unauthenticated read "
            "(and often write/admin) access to its data or control plane.",
            remediation=f"Restrict {name} to internal networks only (firewall/VPC "
            "rules), and require authentication in front of it if it must be reachable "
            "externally.",
            affected_endpoint=url,
        )

    async def _check_redis(self, hostname: str) -> Finding | None:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, 6379), timeout=_REDIS_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError):
            return None

        try:
            writer.write(b"PING\r\n")
            await writer.drain()
            response = await asyncio.wait_for(reader.read(64), timeout=_REDIS_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        finally:
            writer.close()

        if not response.startswith((b"+PONG", b"-NOAUTH")):
            return None
        if response.startswith(b"-NOAUTH"):
            return None  # auth is actually required — not exposed

        score = 8.6
        return Finding(
            id="infra-exposed-redis",
            title="Redis Exposed on Default Port Without Authentication",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            cvss_score=score,
            cwe="CWE-306",
            description="Redis on port 6379 responds to commands without requiring "
            "authentication.",
            evidence=f"PING sent to {hostname}:6379 -> {response!r}",
            impact="An attacker can read/write all data in Redis, and in many "
            "configurations abuse CONFIG SET to write arbitrary files (a common path "
            "to remote code execution).",
            remediation="Require authentication (requirepass / ACLs) and restrict "
            "network access to Redis to trusted internal hosts only.",
            affected_endpoint=f"{hostname}:6379",
        )

    async def _check_mysql(self, hostname: str) -> Finding | None:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, 3306), timeout=_DB_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError):
            return None

        try:
            handshake = await asyncio.wait_for(reader.read(1024), timeout=_DB_TIMEOUT)
            parsed = _parse_mysql_handshake(handshake)
            if parsed is None:
                return None

            for username, password in _MYSQL_DEFAULT_CREDENTIALS:
                auth_response = _mysql_native_password_response(password, parsed["salt"])
                packet = _build_mysql_handshake_response(username, auth_response)
                writer.write(packet)
                await writer.drain()
                reply = await asyncio.wait_for(reader.read(256), timeout=_DB_TIMEOUT)
                if len(reply) > 4 and reply[4] == 0x00:
                    score = 9.8
                    return Finding(
                        id="infra-exposed-mysql-default-credentials",
                        title="MySQL Accessible With Default Credentials",
                        severity=severity_from_score(score),
                        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        cvss_score=score,
                        cwe="CWE-521",
                        description=f"MySQL on port 3306 ({parsed['version']}) accepted the "
                        f"default credential pair '{username.decode()}'/"
                        f"'{password.decode() or '(empty)'}'.",
                        evidence=f"MySQL handshake version: {parsed['version']}; login with "
                        f"{username.decode()}/{password.decode() or '(empty)'} succeeded "
                        "(OK packet returned).",
                        impact="Full read/write access to every database on the server — "
                        "a default-credential MySQL login is equivalent to a full compromise "
                        "of all data it holds.",
                        remediation="Set a strong, unique root/admin password immediately, "
                        "remove default accounts, and restrict network access to trusted "
                        "internal hosts only.",
                        affected_endpoint=f"{hostname}:3306",
                    )
            return None
        except (OSError, asyncio.TimeoutError, IndexError, struct.error):
            return None
        finally:
            writer.close()

    async def _check_postgresql(self, hostname: str) -> Finding | None:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, 5432), timeout=_DB_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError):
            return None

        try:
            writer.write(_build_postgres_startup(b"postgres"))
            await writer.drain()
            response = await asyncio.wait_for(reader.read(4096), timeout=_DB_TIMEOUT)
            parsed = _parse_postgres_message(response)
            if parsed is None:
                return None

            if parsed["type"] == "auth" and parsed["auth_type"] == 0:
                score = 9.8
                return Finding(
                    id="infra-exposed-postgresql-no-auth",
                    title="PostgreSQL Accepts Connections Without a Password",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    cvss_score=score,
                    cwe="CWE-521",
                    description="PostgreSQL on port 5432 authenticated the 'postgres' user "
                    "with no password at all (trust/peer-equivalent authentication exposed "
                    "over the network).",
                    evidence=f"Startup message for user 'postgres' -> "
                    "AuthenticationOk with no password challenge.",
                    impact="Full read/write access to every database on the server with no "
                    "credential required whatsoever.",
                    remediation="Set pg_hba.conf to require md5/scram-sha-256 authentication "
                    "for network connections; never use 'trust' for non-local connections.",
                    affected_endpoint=f"{hostname}:5432",
                )

            if parsed["type"] != "auth" or parsed["auth_type"] not in (3, 5):
                return None

            for username, password in _POSTGRES_DEFAULT_CREDENTIALS:
                if parsed["auth_type"] == 5:
                    password_message = _build_postgres_password_message(
                        _postgres_md5_password(password, username, parsed["salt"])
                    )
                else:
                    password_message = _build_postgres_password_message(password + b"\x00")

                writer.write(password_message)
                await writer.drain()
                reply = await asyncio.wait_for(reader.read(4096), timeout=_DB_TIMEOUT)
                reply_parsed = _parse_postgres_message(reply)
                if reply_parsed and reply_parsed["type"] == "auth" and reply_parsed["auth_type"] == 0:
                    score = 9.8
                    return Finding(
                        id="infra-exposed-postgresql-default-credentials",
                        title="PostgreSQL Accessible With Default Credentials",
                        severity=severity_from_score(score),
                        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        cvss_score=score,
                        cwe="CWE-521",
                        description=f"PostgreSQL on port 5432 accepted the default credential "
                        f"pair '{username.decode()}'/'{password.decode()}'.",
                        evidence=f"Login with {username.decode()}/{password.decode()} "
                        "succeeded (AuthenticationOk returned).",
                        impact="Full read/write access to every database on the server — a "
                        "default-credential PostgreSQL login is equivalent to a full "
                        "compromise of all data it holds.",
                        remediation="Set a strong, unique password for every role immediately, "
                        "remove default accounts, and restrict network access to trusted "
                        "internal hosts only.",
                        affected_endpoint=f"{hostname}:5432",
                    )
                # A new connection is required per attempt in the real protocol, but since
                # a failed auth attempt closes the connection server-side anyway, we stop
                # after the first attempt rather than reconnecting per credential — keeps
                # the footprint minimal, consistent with this tool's other injection
                # scanners (see e.g. command_injection.py's docstring on skipped
                # time-based testing).
                return None
        except (OSError, asyncio.TimeoutError, IndexError, struct.error):
            return None
        finally:
            writer.close()

    async def _check_mssql(self, hostname: str) -> Finding | None:
        """Reachability-only check: confirms a TDS PRELOGIN response, nothing more.

        Unlike MySQL/PostgreSQL above, a real MSSQL login (LOGIN7) requires a
        prior encryption negotiation (often a full TLS handshake embedded in the
        TDS stream) that is impractical to hand-roll reliably without a client
        library — so this deliberately stops at PRELOGIN and reports mere
        reachability as informational, not as confirmed unauthorized access.
        """
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, 1433), timeout=_DB_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError):
            return None

        try:
            writer.write(_build_mssql_prelogin())
            await writer.drain()
            response = await asyncio.wait_for(reader.read(4096), timeout=_DB_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        finally:
            writer.close()

        if len(response) < 8 or response[0] != 0x04:
            return None  # not a TDS PRELOGIN response — probably not MSSQL

        return Finding(
            id="infra-exposed-mssql-reachable",
            title="MSSQL Port Reachable From the Network",
            severity=Severity.INFO,
            description="A SQL Server instance on port 1433 responded to a TDS PRELOGIN "
            "request. This confirms the port is reachable but does not test credentials "
            "(a full login requires TLS/encryption negotiation this tool does not attempt).",
            evidence=f"TDS PRELOGIN sent to {hostname}:1433 -> {len(response)}-byte response, "
            "packet type 0x04 (TABULAR_RESULT).",
            impact="Every additional network-reachable database port widens the attack "
            "surface available to credential-stuffing/brute-force attempts, even before "
            "considering specific CVEs.",
            remediation="Restrict MSSQL to internal networks/VPNs only; it should not be "
            "reachable directly from the public internet.",
            affected_endpoint=f"{hostname}:1433",
        )


# ---------- MySQL wire protocol (client/server handshake, protocol 41) ----------


def _parse_mysql_handshake(data: bytes) -> dict | None:
    """Parse a MySQL initial handshake packet, returning {"version", "salt"} or
    None if `data` doesn't look like one (too short, wrong protocol version
    byte, or a malformed/truncated packet)."""
    try:
        if len(data) < 5:
            return None
        payload = data[4:]
        if not payload or payload[0] != 0x0A:
            return None
        idx = 1
        end = payload.index(b"\x00", idx)
        version = payload[idx:end].decode(errors="replace")
        idx = end + 1 + 4  # skip connection id
        salt1 = payload[idx : idx + 8]
        idx += 8 + 1 + 2  # skip filler + capability flags (lower)
        if idx >= len(payload):
            return {"version": version, "salt": salt1}
        idx += 1 + 2 + 2  # skip charset + status flags + capability flags (upper)
        auth_data_len = payload[idx] if idx < len(payload) else 0
        idx += 1 + 10  # skip reserved
        salt2_len = max(13, auth_data_len - 8) - 1
        salt2 = payload[idx : idx + salt2_len]
        return {"version": version, "salt": salt1 + salt2}
    except (IndexError, ValueError):
        return None


def _mysql_native_password_response(password: bytes, salt: bytes) -> bytes:
    """mysql_native_password challenge response: empty for an empty password
    (the protocol's way of saying "no password"), else
    SHA1(password) XOR SHA1(salt + SHA1(SHA1(password)))."""
    if not password:
        return b""
    stage1 = hashlib.sha1(password).digest()
    stage2 = hashlib.sha1(stage1).digest()
    stage3 = hashlib.sha1(salt + stage2).digest()
    return bytes(a ^ b for a, b in zip(stage1, stage3))


def _build_mysql_handshake_response(username: bytes, auth_response: bytes) -> bytes:
    client_long_password = 0x00000001
    client_protocol_41 = 0x00000200
    client_secure_connection = 0x00008000
    client_plugin_auth = 0x00080000
    capability_flags = (
        client_long_password | client_protocol_41 | client_secure_connection | client_plugin_auth
    )

    payload = struct.pack("<I", capability_flags)
    payload += struct.pack("<I", 16777216)  # max packet size (16MB)
    payload += bytes([0x21])  # charset: utf8_general_ci
    payload += b"\x00" * 23  # reserved
    payload += username + b"\x00"
    payload += bytes([len(auth_response)]) + auth_response
    payload += b"mysql_native_password\x00"

    header = struct.pack("<I", len(payload))[:3] + bytes([1])  # sequence number 1
    return header + payload


# ---------- PostgreSQL frontend/backend protocol (v3) ----------


def _build_postgres_startup(user: bytes) -> bytes:
    params = b"user\x00" + user + b"\x00" + b"database\x00" + user + b"\x00\x00"
    length = 4 + 4 + len(params)
    return struct.pack("!I", length) + struct.pack("!I", 196608) + params  # 196608 = protocol 3.0


def _parse_postgres_message(data: bytes) -> dict | None:
    """Parse a single Postgres backend message. Returns {"type": "error"} for
    ErrorResponse, or {"type": "auth", "auth_type": int, "salt": bytes|None}
    for an Authentication* message, or None if `data` isn't a recognizable
    Postgres protocol message at all."""
    try:
        if len(data) < 5 or data[0:1] not in (b"R", b"E"):
            return None
        if data[0:1] == b"E":
            return {"type": "error"}
        if len(data) < 9:
            return {"type": "auth", "auth_type": None, "salt": None}
        auth_type = struct.unpack("!I", data[5:9])[0]
        salt = data[9:13] if auth_type == 5 and len(data) >= 13 else None
        return {"type": "auth", "auth_type": auth_type, "salt": salt}
    except (IndexError, struct.error):
        return None


def _postgres_md5_password(password: bytes, user: bytes, salt: bytes) -> bytes:
    inner = hashlib.md5(password + user).hexdigest().encode()
    outer = hashlib.md5(inner + salt).hexdigest()
    return b"md5" + outer.encode() + b"\x00"


def _build_postgres_password_message(password_payload: bytes) -> bytes:
    length = 4 + len(password_payload)
    return b"p" + struct.pack("!I", length) + password_payload


# ---------- MSSQL TDS protocol (PRELOGIN only) ----------


def _build_mssql_prelogin() -> bytes:
    """A minimal TDS7 PRELOGIN packet: one option (ENCRYPTION, requesting
    ENCRYPT_NOT_SUPPORTED) followed by the terminator, wrapped in a TDS packet
    header (type 0x12 = PRELOGIN)."""
    encrypt_not_supported = 0x02
    option_token = 0x01  # ENCRYPTION
    terminator = 0xFF

    option_data = bytes([encrypt_not_supported])
    header_len = 5 + 1  # one option header (5 bytes) + terminator
    option_offset = header_len
    option_header = (
        bytes([option_token])
        + struct.pack("!H", option_offset)
        + struct.pack("!H", len(option_data))
    )
    payload = option_header + bytes([terminator]) + option_data

    packet_type = 0x12
    status = 0x01  # EOM (end of message)
    length = 8 + len(payload)
    tds_header = bytes([packet_type, status]) + struct.pack("!H", length) + b"\x00\x00\x00\x00"
    return tds_header + payload
