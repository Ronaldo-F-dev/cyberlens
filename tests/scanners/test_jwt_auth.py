import jwt
import respx
from httpx import Response

from cyberlens.scanners.jwt_auth import JWTAuthScanner
from tests.conftest import make_ctx


@respx.mock
async def test_alg_none_jwt_flagged(http_client):
    forged = jwt.encode({"sub": "user"}, key="", algorithm="none")
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={forged}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert any(f.id == "jwt-alg-none-accepted" for f in output.findings)


@respx.mock
async def test_weak_secret_jwt_flagged(http_client):
    weak_token = jwt.encode({"sub": "user"}, key="secret", algorithm="HS256")
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={weak_token}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert any(f.id == "jwt-weak-secret" for f in output.findings)


@respx.mock
async def test_strong_secret_jwt_passes(http_client):
    strong_token = jwt.encode({"sub": "user"}, key="a-very-long-random-signing-secret", algorithm="HS256")
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={strong_token}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert not any(f.id in ("jwt-alg-none-accepted", "jwt-weak-secret") for f in output.findings)
    assert any(c.label == "JWT signing" for c in output.passed_controls)


@respx.mock
async def test_no_rate_limiting_flagged(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200))
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert any(f.id == "jwt-auth-no-rate-limiting" for f in output.findings)


@respx.mock
async def test_rate_limiting_present_passes(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200))
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(429))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert not any(f.id == "jwt-auth-no-rate-limiting" for f in output.findings)
    assert any(c.label == "Rate limiting" for c in output.passed_controls)
