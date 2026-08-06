import asyncio

import respx
from httpx import Response

from cyberlens.core.http_client import build_client


@respx.mock
async def test_max_concurrency_serializes_requests():
    in_flight = 0
    max_in_flight = 0

    async def side_effect(request):
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return Response(200)

    respx.get("https://target.test/").mock(side_effect=side_effect)

    client = build_client(max_concurrency=1)
    try:
        await asyncio.gather(*[client.get("https://target.test/") for _ in range(5)])
    finally:
        await client.aclose()

    assert max_in_flight == 1


@respx.mock
async def test_delay_sleeps_before_each_request(monkeypatch):
    sleeps = []
    real_sleep = asyncio.sleep

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    respx.get("https://target.test/").mock(return_value=Response(200))

    client = build_client(delay=0.5)
    try:
        await client.get("https://target.test/")
    finally:
        await client.aclose()

    assert 0.5 in sleeps


@respx.mock
async def test_no_throttling_options_behaves_like_plain_client():
    respx.get("https://target.test/").mock(return_value=Response(200, text="ok"))

    client = build_client()
    try:
        response = await client.get("https://target.test/")
    finally:
        await client.aclose()

    assert response.status_code == 200
    assert response.text == "ok"
