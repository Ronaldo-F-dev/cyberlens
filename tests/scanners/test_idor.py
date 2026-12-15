import respx
from httpx import Response

from cyberlens.scanners.idor import IdorScanner, _select_candidates
from tests.conftest import make_ctx


@respx.mock
async def test_no_authenticated_session_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests = ["https://api.target.test/orders/1"]

    output = await IdorScanner().run(ctx)

    assert not output.findings
    assert any("not performed" in c.label for c in output.passed_controls)


@respx.mock
async def test_no_candidates_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.authenticated = True

    output = await IdorScanner().run(ctx)

    assert not output.findings
    assert any("No ID-bearing" in c.label for c in output.passed_controls)


@respx.mock
async def test_sequential_id_idor_detected(http_client):
    respx.get("https://api.target.test/orders/42").mock(
        return_value=Response(200, text="order 42 belongs to Alice " * 5)
    )
    respx.get("https://api.target.test/orders/41").mock(
        return_value=Response(200, text="order 41 belongs to Bob " * 5)
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.authenticated = True
    ctx.observed_get_requests = ["https://api.target.test/orders/42"]

    output = await IdorScanner().run(ctx)

    idor_findings = [f for f in output.findings if f.id.startswith("idor-sequential-id-")]
    assert len(idor_findings) == 1
    assert idor_findings[0].cwe == "CWE-639"


@respx.mock
async def test_sequential_id_idor_confirmed_with_concrete_pii_proof(http_client):
    respx.get("https://api.target.test/orders/42").mock(
        return_value=Response(
            200, json={"id": 42, "email": "alice@example.com", "note": "order details padding"}
        )
    )
    respx.get("https://api.target.test/orders/41").mock(
        return_value=Response(
            200, json={"id": 41, "email": "bob@example.com", "note": "order details padding"}
        )
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.authenticated = True
    ctx.observed_get_requests = ["https://api.target.test/orders/42"]

    output = await IdorScanner().run(ctx)

    idor_findings = [f for f in output.findings if f.id.startswith("idor-sequential-id-")]
    assert len(idor_findings) == 1
    finding = idor_findings[0]
    assert finding.title == "Insecure Direct Object Reference (IDOR, Confirmed)"
    assert "alice@example.com" in finding.evidence
    assert "bob@example.com" in finding.evidence
    assert finding.cvss_score == 8.6


@respx.mock
async def test_no_idor_when_neighbor_id_is_blocked(http_client):
    respx.get("https://api.target.test/orders/42").mock(
        return_value=Response(200, text="order 42 belongs to Alice " * 5)
    )
    respx.get("https://api.target.test/orders/41").mock(return_value=Response(403))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.authenticated = True
    ctx.observed_get_requests = ["https://api.target.test/orders/42"]

    output = await IdorScanner().run(ctx)

    assert not any(f.id.startswith("idor-sequential-id-") for f in output.findings)
    assert any("No IDOR confirmed" in c.label for c in output.passed_controls)


@respx.mock
async def test_missing_authentication_detected(http_client):
    # Neighbor request blocked (403) to isolate this from the sequential-id check.
    respx.get("https://api.target.test/orders/41").mock(return_value=Response(403))
    respx.get("https://api.target.test/orders/42").mock(
        return_value=Response(200, text="order 42 belongs to Alice " * 5)
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.authenticated = True
    ctx.observed_get_requests = ["https://api.target.test/orders/42"]

    output = await IdorScanner().run(ctx)

    auth_findings = [f for f in output.findings if f.id.startswith("broken-access-control-missing-auth-")]
    assert len(auth_findings) == 1
    assert auth_findings[0].cwe == "CWE-306"


@respx.mock
async def test_no_missing_auth_finding_when_anonymous_is_blocked(http_client):
    # respx has no way to distinguish our two httpx.AsyncClient instances by
    # cookies/headers, so this exercises the "anonymous also gets a
    # different/blocked response" branch by returning a distinct body for
    # every call after the first - simulating a server that actually does
    # enforce auth (e.g. redirects to a login page with different content).
    call_count = {"n": 0}

    def side_effect(request):
        call_count["n"] += 1
        if call_count["n"] == 1:
            return Response(200, text="order 42 belongs to Alice " * 5)
        return Response(401, text="Unauthorized")

    respx.get("https://api.target.test/orders/42").mock(side_effect=side_effect)
    respx.get("https://api.target.test/orders/41").mock(return_value=Response(403))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.authenticated = True
    ctx.observed_get_requests = ["https://api.target.test/orders/42"]

    output = await IdorScanner().run(ctx)

    assert not any(f.id.startswith("broken-access-control-missing-auth-") for f in output.findings)


def test_select_candidates_dedupes_by_shape():
    observed = [
        "https://api.target.test/orders/1",
        "https://api.target.test/orders/2",
        "https://api.target.test/orders/3",
    ]

    candidates = _select_candidates(observed)

    assert len(candidates) == 1
    assert candidates[0][0] == "https://api.target.test/orders/1"


def test_select_candidates_ignores_non_numeric_segments():
    observed = [
        "https://api.target.test/v1/health",
        "https://api.target.test/products/abc-not-numeric",
    ]

    candidates = _select_candidates(observed)

    assert candidates == []


def test_select_candidates_picks_last_numeric_segment():
    candidates = _select_candidates(["https://api.target.test/v1/users/42"])

    assert len(candidates) == 1
    url, start, end, id_value = candidates[0]
    assert id_value == "42"
    assert url[start:end] == "42"


def test_select_candidates_respects_max_candidates():
    observed = [f"https://api.target.test/things/{i}/detail" for i in range(50)]

    candidates = _select_candidates(observed)

    assert len(candidates) <= 12
