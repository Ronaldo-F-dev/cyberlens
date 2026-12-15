import respx
from httpx import Response

from cyberlens.scanners.graphql_authz import GraphQLAuthzScanner
from tests.conftest import make_ctx

_SCHEMA_WITH_SENSITIVE_FIELD = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "types": [
                {
                    "name": "Query",
                    "kind": "OBJECT",
                    "fields": [
                        {
                            "name": "allUsers",
                            "type": {
                                "name": None,
                                "kind": "LIST",
                                "ofType": {"name": "User", "kind": "OBJECT", "ofType": None},
                            },
                        },
                        {
                            "name": "ping",
                            "type": {"name": "String", "kind": "SCALAR", "ofType": None},
                        },
                    ],
                },
                {
                    "name": "User",
                    "kind": "OBJECT",
                    "fields": [
                        {"name": "id", "type": {"name": "ID", "kind": "SCALAR", "ofType": None}},
                        {"name": "email", "type": {"name": "String", "kind": "SCALAR", "ofType": None}},
                    ],
                },
            ],
        }
    }
}

_SCHEMA_NO_SENSITIVE_FIELDS = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "types": [
                {
                    "name": "Query",
                    "kind": "OBJECT",
                    "fields": [
                        {"name": "ping", "type": {"name": "String", "kind": "SCALAR", "ofType": None}},
                    ],
                },
            ],
        }
    }
}


@respx.mock
async def test_field_authz_bypass_confirmed_with_data(http_client):
    def graphql_side_effect(request):
        body = request.content.decode()
        if "__schema" in body:
            return Response(200, json=_SCHEMA_WITH_SENSITIVE_FIELD)
        if "allUsers" in body:
            return Response(
                200,
                json={"data": {"allUsers": [{"id": "1", "email": "victim@example.com"}]}},
            )
        return Response(200, json={"data": {}})

    respx.post("https://target.test/graphql").mock(side_effect=graphql_side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await GraphQLAuthzScanner().run(ctx)

    findings = [f for f in output.findings if f.id.startswith("graphql-field-authz-bypass-")]
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-862"
    assert "victim@example.com" in findings[0].evidence


@respx.mock
async def test_no_bypass_when_field_returns_authorization_error(http_client):
    def graphql_side_effect(request):
        body = request.content.decode()
        if "__schema" in body:
            return Response(200, json=_SCHEMA_WITH_SENSITIVE_FIELD)
        if "allUsers" in body:
            return Response(
                200,
                json={"errors": [{"message": "Not authorized"}], "data": {"allUsers": None}},
            )
        return Response(200, json={"data": {}})

    respx.post("https://target.test/graphql").mock(side_effect=graphql_side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await GraphQLAuthzScanner().run(ctx)

    assert not output.findings
    assert any("No GraphQL field-level authorization bypass" in c.label for c in output.passed_controls)


@respx.mock
async def test_no_sensitive_fields_yields_passed_control(http_client):
    respx.post("https://target.test/graphql").mock(return_value=Response(200, json=_SCHEMA_NO_SENSITIVE_FIELDS))

    ctx = make_ctx("https://target.test/", http_client)
    output = await GraphQLAuthzScanner().run(ctx)

    assert not output.findings
    assert any("No sensitive-looking GraphQL query fields" in c.label for c in output.passed_controls)


@respx.mock
async def test_no_introspection_anywhere_yields_passed_control(http_client):
    respx.post(url__regex=r"https://target\.test/.*graphql.*").mock(return_value=Response(400))

    ctx = make_ctx("https://target.test/", http_client)
    output = await GraphQLAuthzScanner().run(ctx)

    assert not output.findings
    assert any("No GraphQL endpoint with introspection enabled" in c.label for c in output.passed_controls)
