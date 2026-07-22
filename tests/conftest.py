import httpx
import pytest

from cyberlens.scanners.base import ScanContext


@pytest.fixture
def http_client():
    client = httpx.AsyncClient(follow_redirects=False)
    yield client


def make_ctx(target: str, client: httpx.AsyncClient) -> ScanContext:
    return ScanContext(target=target, client=client)
