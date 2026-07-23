import struct
from contextlib import contextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import respx
from httpx import Response

from cyberlens.scanners.infra_exposure import InfraExposureScanner
from tests.conftest import make_ctx

_SOCKET_CHECKS = ("_check_redis", "_check_mysql", "_check_postgresql", "_check_mssql")


@contextmanager
def _no_real_socket_checks():
    """Patch every raw-socket check to a no-op, for tests that only care about
    the HTTP-based service checks — without this, InfraExposureScanner.run()
    would attempt a real TCP connection to target.test for each DB/Redis
    check, which tests must never do."""
    with patch.multiple(
        InfraExposureScanner, **{name: AsyncMock(return_value=None) for name in _SOCKET_CHECKS}
    ):
        yield


def _mysql_handshake_bytes(version: str = "8.0.31", salt1: bytes = b"12345678", salt2: bytes = b"123456789012") -> bytes:
    payload = (
        bytes([0x0A])
        + version.encode()
        + b"\x00"
        + b"\x01\x00\x00\x00"
        + salt1
        + b"\x00"
        + b"\xff\xf7"
        + bytes([0x08])
        + b"\x02\x00"
        + b"\x00\x81"
        + bytes([21])
        + b"\x00" * 10
        + salt2
        + b"mysql_native_password\x00"
    )
    header = struct.pack("<I", len(payload))[:3] + bytes([0])
    return header + payload


def _mysql_reply_bytes(ok: bool) -> bytes:
    marker = 0x00 if ok else 0xFF
    return struct.pack("<I", 4)[:3] + bytes([1]) + bytes([marker]) + b"\x00" * 3


def _postgres_auth_ok_bytes() -> bytes:
    return b"R" + struct.pack("!I", 8) + struct.pack("!I", 0)


def _postgres_auth_md5_bytes(salt: bytes = b"abcd") -> bytes:
    return b"R" + struct.pack("!I", 12) + struct.pack("!I", 5) + salt


def _postgres_error_bytes() -> bytes:
    return b"E" + struct.pack("!I", 30) + b"SFATAL\x00" + b"\x00" * 20


def _fake_open_connection(reader, writer):
    async def factory(host, port):
        return reader, writer

    return factory


@respx.mock
async def test_elasticsearch_exposure_detected(http_client):
    respx.get("https://target.test:9200/").mock(
        return_value=Response(200, text='{"cluster_name": "prod-cluster", "version": {}}')
    )
    respx.route().mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    with _no_real_socket_checks():
        output = await InfraExposureScanner().run(ctx)

    assert any(f.id == "infra-exposed-elasticsearch" for f in output.findings)


@respx.mock
async def test_docker_api_exposure_detected(http_client):
    respx.get("https://target.test:2375/version").mock(
        return_value=Response(200, text='{"ApiVersion": "1.41"}')
    )
    respx.route().mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    with _no_real_socket_checks():
        output = await InfraExposureScanner().run(ctx)

    assert any(f.id == "infra-exposed-docker-api" for f in output.findings)


@respx.mock
async def test_no_services_exposed_yields_passed_control(http_client):
    respx.route().mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    with _no_real_socket_checks():
        output = await InfraExposureScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No exposed infrastructure services detected" for c in output.passed_controls)


async def test_redis_ping_response_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"+PONG\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_redis("target.test")

    assert finding is not None
    assert finding.id == "infra-exposed-redis"


async def test_redis_requiring_auth_not_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"-NOAUTH Authentication required.\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_redis("target.test")

    assert finding is None


async def test_redis_connection_refused_not_flagged():
    async def fake_open_connection(host, port):
        raise ConnectionRefusedError()

    with patch("asyncio.open_connection", fake_open_connection):
        finding = await InfraExposureScanner()._check_redis("target.test")

    assert finding is None


async def test_mysql_default_credentials_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[_mysql_handshake_bytes(), _mysql_reply_bytes(ok=True)])
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_mysql("target.test")

    assert finding is not None
    assert finding.id == "infra-exposed-mysql-default-credentials"
    assert "8.0.31" in finding.evidence


async def test_mysql_wrong_credentials_not_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(
        side_effect=[_mysql_handshake_bytes()] + [_mysql_reply_bytes(ok=False)] * 4
    )
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_mysql("target.test")

    assert finding is None


async def test_mysql_malformed_handshake_not_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"not a mysql handshake")
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_mysql("target.test")

    assert finding is None


async def test_mysql_connection_refused_not_flagged():
    async def fake_open_connection(host, port):
        raise ConnectionRefusedError()

    with patch("asyncio.open_connection", fake_open_connection):
        finding = await InfraExposureScanner()._check_mysql("target.test")

    assert finding is None


async def test_postgresql_trust_auth_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=_postgres_auth_ok_bytes())
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_postgresql("target.test")

    assert finding is not None
    assert finding.id == "infra-exposed-postgresql-no-auth"


async def test_postgresql_default_credentials_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[_postgres_auth_md5_bytes(), _postgres_auth_ok_bytes()])
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_postgresql("target.test")

    assert finding is not None
    assert finding.id == "infra-exposed-postgresql-default-credentials"


async def test_postgresql_wrong_credentials_not_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[_postgres_auth_md5_bytes(), _postgres_error_bytes()])
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_postgresql("target.test")

    assert finding is None


async def test_postgresql_non_postgres_response_not_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"garbage bytes not postgres protocol")
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_postgresql("target.test")

    assert finding is None


async def test_postgresql_connection_refused_not_flagged():
    async def fake_open_connection(host, port):
        raise ConnectionRefusedError()

    with patch("asyncio.open_connection", fake_open_connection):
        finding = await InfraExposureScanner()._check_postgresql("target.test")

    assert finding is None


async def test_mssql_prelogin_response_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=bytes([0x04, 0x01, 0x00, 0x1a, 0, 0, 0, 0]) + b"\x00" * 10)
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_mssql("target.test")

    assert finding is not None
    assert finding.id == "infra-exposed-mssql-reachable"


async def test_mssql_non_tds_response_not_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"HTTP/1.1 400 Bad Request\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()

    with patch("asyncio.open_connection", _fake_open_connection(reader, writer)):
        finding = await InfraExposureScanner()._check_mssql("target.test")

    assert finding is None


async def test_mssql_connection_refused_not_flagged():
    async def fake_open_connection(host, port):
        raise ConnectionRefusedError()

    with patch("asyncio.open_connection", fake_open_connection):
        finding = await InfraExposureScanner()._check_mssql("target.test")

    assert finding is None
