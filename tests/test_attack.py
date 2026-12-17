from cyberlens.core.attack import _BY_ID_PREFIX, _TECHNIQUES, techniques_for


def test_sqli_error_based_maps_to_exploit_public_facing_application():
    techniques = techniques_for("sqli-error-based-abc123")

    assert [t.id for t in techniques] == ["T1190"]
    assert techniques[0].tactic_id == "TA0001"


def test_sqli_union_based_maps_to_data_collection_too():
    techniques = techniques_for("sqli-union-based-abc123")
    assert [t.id for t in techniques] == ["T1190", "T1213"]


def test_dom_xss_maps_to_same_technique_as_reflected_xss():
    assert [t.id for t in techniques_for("dom-xss-confirmed-abc123")] == ["T1059.007"]


def test_csp_weaknesses_map_to_javascript_execution():
    for finding_id in (
        "csp-unsafe-inline-script",
        "csp-unsafe-eval-script",
        "csp-wildcard-script-source",
        "csp-static-nonce-reused",
    ):
        assert [t.id for t in techniques_for(finding_id)] == ["T1059.007"]


def test_jwt_privilege_escalation_maps_to_forgery_and_default_creds():
    techniques = techniques_for("jwt-privilege-escalation-proven-console")
    assert [t.id for t in techniques] == ["T1606", "T1078"]


def test_jwt_rs256_alg_confusion_maps_to_forge_web_credentials():
    assert [t.id for t in techniques_for("jwt-rs256-alg-confusion-key-exposed")] == ["T1606"]


def test_sqli_auth_bypass_maps_to_exploit_and_valid_accounts():
    techniques = techniques_for("sqli-auth-bypass-confirmed-abc123")
    assert [t.id for t in techniques] == ["T1190", "T1078"]


def test_mass_assignment_confirmed_maps_to_exploit_and_valid_accounts():
    techniques = techniques_for("mass-assignment-privilege-escalation-confirmed")
    assert [t.id for t in techniques] == ["T1190", "T1078"]


def test_mass_assignment_heuristic_maps_to_exploit_only():
    techniques = techniques_for("mass-assignment-field-accepted")
    assert [t.id for t in techniques] == ["T1190"]


def test_file_upload_rce_maps_to_exploit_and_execution():
    techniques = techniques_for("file-upload-rce-confirmed")
    assert [t.id for t in techniques] == ["T1190", "T1059"]


def test_file_upload_unrestricted_maps_to_exploit_only():
    techniques = techniques_for("file-upload-unrestricted-type")
    assert [t.id for t in techniques] == ["T1190"]


def test_graphql_field_authz_bypass_maps_to_exploit_and_data_collection():
    techniques = techniques_for("graphql-field-authz-bypass-users")
    assert [t.id for t in techniques] == ["T1190", "T1213"]


def test_graphql_unbounded_query_batching_maps_to_brute_force():
    assert [t.id for t in techniques_for("graphql-unbounded-query-batching")] == ["T1110"]


def test_deserialization_signature_maps_to_exploit_only():
    techniques = techniques_for("deserialization-signature-detected")
    assert [t.id for t in techniques] == ["T1190"]


def test_api_version_bola_maps_to_exploit_only():
    techniques = techniques_for("api-version-bola-confirmed")
    assert [t.id for t in techniques] == ["T1190"]


def test_phone_pii_exposure_maps_to_data_collection():
    techniques = techniques_for("phone-pii-exposure-confirmed")
    assert [t.id for t in techniques] == ["T1213"]


def test_vhost_discovery_maps_to_network_recon():
    techniques = techniques_for("vhost-discovery-dev-target-test")
    assert [t.id for t in techniques] == ["T1590.005"]


def test_origin_ip_exposed_maps_to_exploit_and_network_recon():
    techniques = techniques_for("origin-ip-exposed-203-0-113-10")
    assert [t.id for t in techniques] == ["T1190", "T1590.005"]


def test_unmapped_finding_id_returns_empty_list():
    assert techniques_for("csrf-missing-token-abc123") == []
    assert techniques_for("totally-unknown-prefix-xyz") == []


def test_subdomain_takeover_maps_to_compromise_infrastructure_domains():
    techniques = techniques_for("subdomain-takeover-example.com-github-pages")
    assert [t.id for t in techniques] == ["T1584.001"]


def test_more_specific_infra_exposed_prefix_wins_over_generic_fallback():
    assert [t.id for t in techniques_for("infra-exposed-mysql-default-credentials-x")] == ["T1078"]
    assert [t.id for t in techniques_for("infra-exposed-redis-x")] == ["T1190"]
    # A fingerprint this scanner emits with no dedicated entry still falls through to
    # the scanner's own generic "infra-exposed-" mapping, not an empty list.
    assert [t.id for t in techniques_for("infra-exposed-elasticsearch-x")] == ["T1190"]


def test_every_prefix_resolves_to_known_technique_ids():
    for _prefix, technique_ids in _BY_ID_PREFIX:
        for technique_id in technique_ids:
            assert technique_id in _TECHNIQUES, f"{technique_id} has no entry in _TECHNIQUES"


def test_no_prefix_is_shadowed_by_an_earlier_shorter_prefix():
    """Every prefix must win on its own merits — a shorter, earlier-listed prefix
    that happens to also match must map to the exact same techniques, or the order
    in _BY_ID_PREFIX is silently hiding the more specific entry."""
    for i, (prefix, technique_ids) in enumerate(_BY_ID_PREFIX):
        for earlier_prefix, earlier_technique_ids in _BY_ID_PREFIX[:i]:
            if prefix.startswith(earlier_prefix):
                assert technique_ids == earlier_technique_ids, (
                    f"{prefix!r} is shadowed by earlier entry {earlier_prefix!r} "
                    f"with different techniques"
                )
