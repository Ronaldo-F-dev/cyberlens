from unittest.mock import AsyncMock, MagicMock, patch

import respx
from httpx import Response

from cyberlens.scanners.infra_exposure import InfraExposureScanner
from tests.conftest import make_ctx


@respx.mock
async def test_elasticsearch_exposure_detected(http_client):
    respx.get("https://target.test:9200/").mock(
        return_value=Response(200, text='{"cluster_name": "prod-cluster", "version": {}}')
    )
    respx.route().mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    with patch.object(InfraExposureScanner, "_check_redis", AsyncMock(return_value=None)):
        output = await InfraExposureScanner().run(ctx)

    assert any(f.id == "infra-exposed-elasticsearch" for f in output.findings)


@respx.mock
async def test_docker_api_exposure_detected(http_client):
    respx.get("https://target.test:2375/version").mock(
        return_value=Response(200, text='{"ApiVersion": "1.41"}')
    )
    respx.route().mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    with patch.object(InfraExposureScanner, "_check_redis", AsyncMock(return_value=None)):
        output = await InfraExposureScanner().run(ctx)

    assert any(f.id == "infra-exposed-docker-api" for f in output.findings)


@respx.mock
async def test_no_services_exposed_yields_passed_control(http_client):
    respx.route().mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    with patch.object(InfraExposureScanner, "_check_redis", AsyncMock(return_value=None)):
        output = await InfraExposureScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No exposed infrastructure services detected" for c in output.passed_controls)


async def test_redis_ping_response_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"+PONG\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()

    async def fake_open_connection(host, port):
        return reader, writer

    with patch("asyncio.open_connection", fake_open_connection):
        finding = await InfraExposureScanner()._check_redis("target.test")

    assert finding is not None
    assert finding.id == "infra-exposed-redis"


async def test_redis_requiring_auth_not_flagged():
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"-NOAUTH Authentication required.\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()

    async def fake_open_connection(host, port):
        return reader, writer

    with patch("asyncio.open_connection", fake_open_connection):
        finding = await InfraExposureScanner()._check_redis("target.test")

    assert finding is None


async def test_redis_connection_refused_not_flagged():
    async def fake_open_connection(host, port):
        raise ConnectionRefusedError()

    with patch("asyncio.open_connection", fake_open_connection):
        finding = await InfraExposureScanner()._check_redis("target.test")

    assert finding is None
