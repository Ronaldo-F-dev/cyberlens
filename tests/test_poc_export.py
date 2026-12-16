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


def test_file_upload_rce_poc_compiles_and_embeds_url():
    finding = _finding(
        "file-upload-rce-confirmed",
        poc_context={"url": "https://t.test/uploads/cyberlens-test-abc.php"},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "cyberlens-test-abc.php" in script


def test_idor_missing_auth_poc_compiles_and_embeds_url():
    finding = _finding(
        "broken-access-control-missing-auth-abc",
        poc_context={"url": "https://t.test/api/orders/42"},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "https://t.test/api/orders/42" in script


def test_idor_sequential_id_has_no_poc():
    # Deliberately uncovered: reproducing it needs the real authenticated
    # session's own cookies/token, which this tool won't embed in a report.
    finding = _finding(
        "idor-sequential-id-abc",
        verify_context=None,
    )

    assert generate_poc(finding) is None


def test_sqli_auth_bypass_poc_compiles_and_embeds_payload():
    finding = _finding(
        "sqli-auth-bypass-confirmed-abc",
        poc_context={
            "action": "https://t.test/login",
            "method": "post",
            "field_names": ["username", "password"],
            "payload": "' OR '1'='1'-- -",
        },
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "OR '1'='1'" in script
    assert "username" in script and "password" in script
    assert "JS-driven" in script


def test_mass_assignment_poc_compiles_and_never_reregisters():
    finding = _finding(
        "mass-assignment-privilege-escalation-confirmed",
        poc_context={
            "login_action": "https://t.test/login",
            "login_method": "post",
            "login_fields": [
                {"name": "email", "type": "email"},
                {"name": "password", "type": "password"},
            ],
            "email": "cyberlens@example.com",
            "password": "Pw123!",
            "escalation_url": "https://t.test/admin",
        },
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "cyberlens@example.com" in script
    assert "Pw123!" in script
    assert "https://t.test/admin" in script
    assert "never registers a new one" in script


def test_discovery_exposed_poc_compiles_and_embeds_url():
    finding = _finding(
        "discovery-exposed-actuator-heapdump",
        poc_context={"url": "https://t.test/actuator/heapdump"},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "https://t.test/actuator/heapdump" in script


def test_phone_pii_exposure_poc_compiles_and_embeds_url():
    finding = _finding(
        "phone-pii-exposure-confirmed",
        poc_context={"url": "https://t.test/api/users"},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "https://t.test/api/users" in script


def test_vhost_discovery_poc_compiles_and_embeds_candidate_host():
    finding = _finding(
        "vhost-discovery-dev-t-test",
        poc_context={"ip": "203.0.113.10", "port": 443, "scheme": "https", "candidate_host": "dev.t.test"},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "203.0.113.10" in script
    assert "dev.t.test" in script
    assert "ssl.SSLContext" in script


def test_origin_ip_exposed_poc_compiles_and_embeds_candidate_ip():
    finding = _finding(
        "origin-ip-exposed-203-0-113-10",
        poc_context={"candidate_ip": "203.0.113.10", "hostname": "t.test", "port": 443, "scheme": "https"},
    )

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert "203.0.113.10" in script
    assert "t.test" in script


def test_untrusted_values_are_safely_escaped_not_injected():
    # A URL containing a quote and executable-looking text must end up as an inert
    # repr()'d string literal, never as unescaped code the generated script would run.
    malicious_url = "https://t.test/'; import os; os.system('id'); #"
    finding = _finding("bfla-confirmed-abc", poc_context={"url": malicious_url})

    script = generate_poc(finding)

    assert script is not None
    compile(script, "<poc>", "exec")
    assert f"URL = {malicious_url!r}" in script
