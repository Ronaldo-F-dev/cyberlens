import json
from pathlib import Path

from cyberlens.core.session_import import load_session
from tests.conftest import make_ctx


def _write(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "session.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _storage_state(cookies=None, origins=None) -> dict:
    return {"cookies": cookies or [], "origins": origins or []}


async def test_load_session_applies_cookies_and_marks_authenticated(tmp_path, http_client):
    data = _storage_state(
        cookies=[
            {"name": "sessionid", "value": "abc123", "domain": "target.test", "path": "/"},
        ],
    )
    path = _write(tmp_path, data)
    ctx = make_ctx("https://target.test/", http_client)

    success, detail = load_session(ctx, path, "https://target.test/")

    assert success is True
    assert ctx.authenticated is True
    assert ctx.auth_cookies == data["cookies"]
    assert ctx.client.cookies.get("sessionid") == "abc123"
    assert "session.json" in detail


async def test_load_session_only_applies_local_storage_for_matching_origin(tmp_path, http_client):
    data = _storage_state(
        origins=[
            {
                "origin": "https://sso.other-provider.test",
                "localStorage": [{"name": "idp_internal", "value": "x" * 30}],
            },
            {
                "origin": "https://target.test",
                "localStorage": [{"name": "access_token", "value": "y" * 30}],
            },
        ],
    )
    path = _write(tmp_path, data)
    ctx = make_ctx("https://target.test/", http_client)

    success, _ = load_session(ctx, path, "https://target.test/")

    assert success is True
    assert ctx.auth_local_storage == {"access_token": "y" * 30}
    assert ctx.client.headers["Authorization"] == f"Bearer {'y' * 30}"


async def test_load_session_fails_on_missing_file(tmp_path, http_client):
    ctx = make_ctx("https://target.test/", http_client)

    success, detail = load_session(ctx, tmp_path / "does-not-exist.json", "https://target.test/")

    assert success is False
    assert ctx.authenticated is False
    assert "could not read" in detail


async def test_load_session_fails_on_invalid_json(tmp_path, http_client):
    path = tmp_path / "session.json"
    path.write_text("not json at all", encoding="utf-8")
    ctx = make_ctx("https://target.test/", http_client)

    success, detail = load_session(ctx, path, "https://target.test/")

    assert success is False
    assert "not valid JSON" in detail


async def test_load_session_fails_when_not_a_storage_state_file(tmp_path, http_client):
    path = _write(tmp_path, {"foo": "bar"})
    ctx = make_ctx("https://target.test/", http_client)

    success, detail = load_session(ctx, path, "https://target.test/")

    assert success is False
    assert "storage_state" in detail


async def test_load_session_fails_when_nothing_usable_for_target(tmp_path, http_client):
    data = _storage_state(
        origins=[
            {
                "origin": "https://unrelated.test",
                "localStorage": [{"name": "token", "value": "z" * 30}],
            }
        ],
    )
    path = _write(tmp_path, data)
    ctx = make_ctx("https://target.test/", http_client)

    success, detail = load_session(ctx, path, "https://target.test/")

    assert success is False
    assert ctx.authenticated is False
    assert "no cookies and no localStorage entries" in detail


async def test_load_session_tolerates_an_unreadable_cookie_entry(tmp_path, http_client):
    """A malformed cookie dict (missing 'name'/'value') must not abort the whole
    import — any other usable cookies/localStorage still get applied."""
    data = _storage_state(
        cookies=[
            {"domain": "target.test"},  # malformed, no name/value
            {"name": "good", "value": "ok", "domain": "target.test", "path": "/"},
        ],
    )
    path = _write(tmp_path, data)
    ctx = make_ctx("https://target.test/", http_client)

    success, _ = load_session(ctx, path, "https://target.test/")

    assert success is True
    assert ctx.client.cookies.get("good") == "ok"
