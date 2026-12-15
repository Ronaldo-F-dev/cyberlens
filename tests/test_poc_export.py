from cyberlens.core.models import Finding, Severity
from cyberlens.core.poc_export import generate_poc


def _finding(id_: str, **kwargs) -> Finding:
    return Finding(id=id_, title=id_, severity=Severity.HIGH, description="d", **kwargs)


def test_no_context_yields_no_poc():
    finding = _finding("bfla-confirmed-abc")

    assert generate_poc(finding) is None


def test_unhandled_finding_id_yields_no_poc():
    finding = _finding("idor-confirmed-abc", poc_context={"url": "https://t.test/x"})

    assert generate_poc(finding) is None


def test_jwt_escalation_poc_compiles_and_embeds_values():
    finding = _finding(
        "jwt-privilege-escalation-proven-admin",
        poc_context={"url": "https://t.test/admin", "forged_headers": {"Authorization": "Bearer x"}},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "https://t.test/admin" in script
    assert "Bearer x" in script


def test_bfla_poc_uses_verify_context_as_fallback():
    finding = _finding("bfla-confirmed-abc", verify_context={"url": "https://t.test/admin"})

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "https://t.test/admin" in script


def test_graphql_poc_compiles_and_embeds_query():
    finding = _finding(
        "graphql-field-authz-bypass-allusers",
        poc_context={"url": "https://t.test/graphql", "query": "query { allUsers { id } }"},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "allUsers" in script


def test_api_version_bola_poc_compiles_and_embeds_both_urls():
    finding = _finding(
        "api-version-bola-confirmed",
        poc_context={"original_url": "https://t.test/api/v2/x", "alt_url": "https://t.test/api/v1/x"},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "v2" in script
    assert "v1" in script


def test_untrusted_values_are_safely_escaped_not_injected():
    # A URL containing a quote and executable-looking text must end up as an inert
    # repr()'d string literal, never as unescaped code the generated script would run.
    malicious_url = "https://t.test/'; import os; os.system('id'); #"
    finding = _finding("bfla-confirmed-abc", poc_context={"url": malicious_url})

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert f"URL = {malicious_url!r}" in script
