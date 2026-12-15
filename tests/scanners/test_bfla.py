import respx
from httpx import Response

from cyberlens.scanners.bfla import BFLAScanner
from tests.conftest import make_ctx

_NOT_FOUND_TEXT = "<html><body>404 not found</body></html>"


@respx.mock
async def test_anonymous_access_to_admin_path_confirmed(http_client):
    respx.get(url__regex=r"https://target\.test/cyberlens-nonexistent-.*").mock(
        return_value=Response(404, text=_NOT_FOUND_TEXT)
    )
    respx.get("https://target.test/actuator/env").mock(
        return_value=Response(
            200,
            text="<html><head><title>Environment</title></head><body>"
            + "server.port=8080 " * 30
            + "</body></html>",
        )
    )
    # every other candidate path: same as baseline (soft-404-safe) or a real 404
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404, text=_NOT_FOUND_TEXT))

    ctx = make_ctx("https://target.test/", http_client)

    output = await BFLAScanner().run(ctx)

    confirmed = [f for f in output.findings if f.id.startswith("bfla-confirmed-")]
    assert len(confirmed) == 1
    assert confirmed[0].cwe == "CWE-862"
    assert "actuator/env" in confirmed[0].affected_endpoint
    assert "Environment" in confirmed[0].evidence


@respx.mock
async def test_login_gated_admin_path_not_flagged(http_client):
    respx.get(url__regex=r"https://target\.test/cyberlens-nonexistent-.*").mock(
        return_value=Response(404, text=_NOT_FOUND_TEXT)
    )
    respx.get("https://target.test/console").mock(
        return_value=Response(200, text="<html><body>Please log in to continue</body></html>")
    )
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404, text=_NOT_FOUND_TEXT))

    ctx = make_ctx("https://target.test/", http_client)

    output = await BFLAScanner().run(ctx)

    assert not output.findings


@respx.mock
async def test_soft_404_spa_shell_does_not_false_positive(http_client):
    # Every path, including the random nonexistent baseline probe, returns
    # the exact same SPA shell - must not be flagged as "every admin path works".
    shell = "<html><body><div id='app'></div></body></html>"
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(200, text=shell))

    ctx = make_ctx("https://target.test/", http_client)

    output = await BFLAScanner().run(ctx)

    assert not output.findings


@respx.mock
async def test_authenticated_only_access_flagged_as_heuristic(http_client):
    respx.get(url__regex=r"https://target\.test/cyberlens-nonexistent-.*").mock(
        return_value=Response(404, text=_NOT_FOUND_TEXT)
    )

    def side_effect(request):
        if request.headers.get("Authorization") == "Bearer test-token":
            return Response(200, text="<html><body>" + "user management panel " * 20 + "</body></html>")
        return Response(200, text="<html><body>Please log in to continue</body></html>")

    respx.get("https://target.test/manage").mock(side_effect=side_effect)
    respx.get(url__regex=r"https://target\.test/(?!manage$).*").mock(
        return_value=Response(404, text=_NOT_FOUND_TEXT)
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.authenticated = True
    ctx.client.headers["Authorization"] = "Bearer test-token"

    output = await BFLAScanner().run(ctx)

    heuristic = [f for f in output.findings if f.id.startswith("bfla-heuristic-")]
    assert len(heuristic) == 1
    assert "manage" in heuristic[0].affected_endpoint


@respx.mock
async def test_confirmed_finding_verify_reproduces(http_client):
    respx.get(url__regex=r"https://target\.test/cyberlens-nonexistent-.*").mock(
        return_value=Response(404, text=_NOT_FOUND_TEXT)
    )
    respx.get("https://target.test/actuator/env").mock(
        return_value=Response(200, text="<html><body>" + "server.port=8080 " * 30 + "</body></html>")
    )
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404, text=_NOT_FOUND_TEXT))

    ctx = make_ctx("https://target.test/", http_client)
    output = await BFLAScanner().run(ctx)
    finding = next(f for f in output.findings if f.id.startswith("bfla-confirmed-"))

    await BFLAScanner().verify(ctx, finding)

    assert finding.verification_status == "reproduced"


@respx.mock
async def test_heuristic_finding_stays_unverified(http_client):
    respx.get(url__regex=r"https://target\.test/cyberlens-nonexistent-.*").mock(
        return_value=Response(404, text=_NOT_FOUND_TEXT)
    )

    def side_effect(request):
        if request.headers.get("Authorization") == "Bearer test-token":
            return Response(200, text="<html><body>" + "user management panel " * 20 + "</body></html>")
        return Response(200, text="<html><body>Please log in to continue</body></html>")

    respx.get("https://target.test/manage").mock(side_effect=side_effect)
    respx.get(url__regex=r"https://target\.test/(?!manage$).*").mock(
        return_value=Response(404, text=_NOT_FOUND_TEXT)
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.authenticated = True
    ctx.client.headers["Authorization"] = "Bearer test-token"
    output = await BFLAScanner().run(ctx)
    finding = next(f for f in output.findings if f.id.startswith("bfla-heuristic-"))

    await BFLAScanner().verify(ctx, finding)

    assert finding.verification_status is None


async def test_no_candidates_yields_passed_control(http_client, monkeypatch):
    import cyberlens.core.admin_candidates as admin_candidates_module

    monkeypatch.setattr(admin_candidates_module, "CANDIDATE_PATHS", ())
    ctx = make_ctx("https://target.test/", http_client)

    output = await BFLAScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No admin-like function endpoints to test" for c in output.passed_controls)
