"""Tests for the admin-endpoint candidate list shared by bfla.py and jwt_auth.py."""

from cyberlens.core.admin_candidates import select_admin_candidates
from tests.conftest import make_ctx


def test_select_admin_candidates_includes_curated_paths(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    candidates = select_admin_candidates(ctx, max_candidates=21)

    assert "https://target.test/wp-admin/" in candidates
    assert "https://target.test/actuator/env" in candidates


def test_select_admin_candidates_includes_observed_admin_like_endpoints(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/staff/users")

    candidates = select_admin_candidates(ctx, max_candidates=21)

    assert "https://target.test/api/staff/users" in candidates


def test_select_admin_candidates_ignores_non_admin_observed_endpoints(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.observed_get_requests.append("https://target.test/api/products")

    candidates = select_admin_candidates(ctx, max_candidates=21)

    assert "https://target.test/api/products" not in candidates


def test_select_admin_candidates_respects_max_candidates(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    candidates = select_admin_candidates(ctx, max_candidates=3)

    assert len(candidates) == 3
