import json

import respx
from httpx import Response

from cyberlens.scanners.graphql_batching import GraphQLBatchingScanner
from tests.conftest import make_ctx


@respx.mock
async def test_no_graphql_endpoint_passes(http_client):
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await GraphQLBatchingScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "GraphQL query batching not performed" for c in output.passed_controls)


@respx.mock
async def test_unbounded_batching_flagged(http_client):
    def side_effect(request):
        body = json.loads(request.content)
        if isinstance(body, list):
            return Response(200, json=[{"data": {"__typename": "Query"}} for _ in body])
        return Response(200, json={"data": {"__typename": "Query"}})

    respx.post("https://target.test/graphql").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await GraphQLBatchingScanner().run(ctx)

    assert any(f.id == "graphql-unbounded-query-batching" for f in output.findings)


@respx.mock
async def test_limited_batching_passes(http_client):
    def side_effect(request):
        body = json.loads(request.content)
        if isinstance(body, list):
            return Response(200, json=[{"data": {"__typename": "Query"}} for _ in body[:5]])
        return Response(200, json={"data": {"__typename": "Query"}})

    respx.post("https://target.test/graphql").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await GraphQLBatchingScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "GraphQL query batching is limited" for c in output.passed_controls)


@respx.mock
async def test_batch_rejected_outright_passes(http_client):
    def side_effect(request):
        body = json.loads(request.content)
        if isinstance(body, list):
            return Response(400, json={"errors": [{"message": "Batching disabled"}]})
        return Response(200, json={"data": {"__typename": "Query"}})

    respx.post("https://target.test/graphql").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await GraphQLBatchingScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "GraphQL query batching is limited" for c in output.passed_controls)
