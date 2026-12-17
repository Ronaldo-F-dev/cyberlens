import json

import jwt
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import Response
from jwt.algorithms import RSAAlgorithm

from cyberlens.scanners.jwt_auth import JWTAuthScanner
from tests.conftest import make_ctx


def _rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


@respx.mock
async def test_alg_none_jwt_flagged(http_client):
    forged = jwt.encode({"sub": "user"}, key="", algorithm="none")
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={forged}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))
    # No admin endpoint grants access, forged or not - no escalation to prove here.
    respx.get(url__regex=r"https://target\.test/.+").mock(return_value=Response(404))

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
    respx.get(url__regex=r"https://target\.test/.+").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert any(f.id == "jwt-weak-secret" for f in output.findings)


@respx.mock
async def test_alg_none_jwt_escalation_proven_when_admin_endpoint_accepts_forged_token(http_client):
    forged = jwt.encode({"sub": "user"}, key="", algorithm="none")
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={forged}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))

    def admin_side_effect(request):
        if "session" in request.headers.get("cookie", ""):
            return Response(200, text="<html><body>Admin dashboard</body></html>")
        return Response(403, text="<html><body>Forbidden</body></html>")

    respx.get("https://target.test/console").mock(side_effect=admin_side_effect)
    respx.get(url__regex=r"https://target\.test/(?!console$).+").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    escalation = [f for f in output.findings if f.id.startswith("jwt-privilege-escalation-proven-")]
    assert len(escalation) == 1
    assert "console" in escalation[0].affected_endpoint
    assert escalation[0].cwe == "CWE-863"


@respx.mock
async def test_escalation_finding_verify_reproduces(http_client):
    forged = jwt.encode({"sub": "user"}, key="", algorithm="none")
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={forged}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))

    def admin_side_effect(request):
        if "session" in request.headers.get("cookie", ""):
            return Response(200, text="<html><body>Admin dashboard</body></html>")
        return Response(403, text="<html><body>Forbidden</body></html>")

    respx.get("https://target.test/console").mock(side_effect=admin_side_effect)
    respx.get(url__regex=r"https://target\.test/(?!console$).+").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    finding = next(f for f in output.findings if f.id.startswith("jwt-privilege-escalation-proven-"))
    await JWTAuthScanner().verify(ctx, finding)

    assert finding.verification_status == "reproduced"


@respx.mock
async def test_escalation_finding_verify_not_reproduced_when_access_control_fixed(http_client):
    forged = jwt.encode({"sub": "user"}, key="", algorithm="none")
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={forged}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))

    call_count = {"n": 0}

    def admin_side_effect(request):
        call_count["n"] += 1
        # Granted during the initial scan (calls 1-2), fixed by the time verify() re-probes.
        if call_count["n"] <= 2 and "session" in request.headers.get("cookie", ""):
            return Response(200, text="<html><body>Admin dashboard</body></html>")
        return Response(403, text="<html><body>Forbidden</body></html>")

    respx.get("https://target.test/console").mock(side_effect=admin_side_effect)
    respx.get(url__regex=r"https://target\.test/(?!console$).+").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    finding = next(f for f in output.findings if f.id.startswith("jwt-privilege-escalation-proven-"))
    await JWTAuthScanner().verify(ctx, finding)

    assert finding.verification_status == "not_reproduced"


@respx.mock
async def test_weak_secret_jwt_escalation_not_claimed_when_no_admin_endpoint_is_gained(http_client):
    weak_token = jwt.encode({"sub": "user"}, key="secret", algorithm="HS256")
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={weak_token}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))
    # Every admin candidate is reachable anonymously too (e.g. a public status page) -
    # nothing distinguishes the forged token, so no escalation proof should be claimed.
    respx.get(url__regex=r"https://target\.test/.+").mock(
        return_value=Response(200, text="<html><body>public info</body></html>")
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert not any(f.id.startswith("jwt-privilege-escalation-proven-") for f in output.findings)


@respx.mock
async def test_rs256_alg_confusion_flagged_when_jwks_exposes_matching_key(http_client):
    private_key, public_key = _rsa_keypair()
    token = jwt.encode({"sub": "user"}, key=private_key, algorithm="RS256")
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))

    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={token}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))
    respx.get("https://target.test/.well-known/jwks.json").mock(
        return_value=Response(200, json={"keys": [jwk]})
    )
    respx.get(url__regex=r"https://target\.test/(?!\.well-known/jwks\.json$).+").mock(
        return_value=Response(404)
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert any(f.id == "jwt-rs256-alg-confusion-key-exposed" for f in output.findings)


@respx.mock
async def test_rs256_alg_confusion_escalation_proven_when_admin_endpoint_accepts_forged_token(http_client):
    private_key, public_key = _rsa_keypair()
    token = jwt.encode({"sub": "user"}, key=private_key, algorithm="RS256")
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))

    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={token}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))
    respx.get("https://target.test/.well-known/jwks.json").mock(
        return_value=Response(200, json={"keys": [jwk]})
    )

    def admin_side_effect(request):
        if "session" in request.headers.get("cookie", ""):
            return Response(200, text="<html><body>Admin dashboard</body></html>")
        return Response(403, text="<html><body>Forbidden</body></html>")

    respx.get("https://target.test/console").mock(side_effect=admin_side_effect)
    respx.get(
        url__regex=r"https://target\.test/(?!\.well-known/jwks\.json$)(?!console$).+"
    ).mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert any(f.id == "jwt-rs256-alg-confusion-key-exposed" for f in output.findings)
    escalation = [f for f in output.findings if f.id.startswith("jwt-privilege-escalation-proven-")]
    assert len(escalation) == 1


@respx.mock
async def test_rs256_without_reachable_jwks_passes(http_client):
    private_key, _ = _rsa_keypair()
    token = jwt.encode({"sub": "user"}, key=private_key, algorithm="RS256")

    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={token}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))
    respx.get(url__regex=r"https://target\.test/.+").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert not any(f.id == "jwt-rs256-alg-confusion-key-exposed" for f in output.findings)
    assert any(c.label == "JWT signing" for c in output.passed_controls)


@respx.mock
async def test_rs256_alg_confusion_not_flagged_when_jwks_has_multiple_keys_and_no_kid(http_client):
    private_key, public_key = _rsa_keypair()
    other_private_key, other_public_key = _rsa_keypair()
    token = jwt.encode({"sub": "user"}, key=private_key, algorithm="RS256")
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))
    other_jwk = json.loads(RSAAlgorithm.to_jwk(other_public_key))

    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", f"session={token}; Path=/")])
    )
    respx.post("https://target.test/api/v1/auth/login").mock(return_value=Response(401))
    respx.get("https://target.test/.well-known/jwks.json").mock(
        return_value=Response(200, json={"keys": [jwk, other_jwk]})
    )
    respx.get(url__regex=r"https://target\.test/(?!\.well-known/jwks\.json$).+").mock(
        return_value=Response(404)
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await JWTAuthScanner().run(ctx)

    assert not any(f.id == "jwt-rs256-alg-confusion-key-exposed" for f in output.findings)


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
