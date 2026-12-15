import httpx

from cyberlens.core.proof_snippet import extract_data_snippet, extract_html_snippet, extract_json_pii


def _response(body: str, content_type: str = "application/json") -> httpx.Response:
    return httpx.Response(200, headers={"content-type": content_type}, text=body)


def test_extract_json_pii_from_object():
    assert extract_json_pii('{"id": 42, "email": "victim@example.com"}') == "email: victim@example.com"


def test_extract_json_pii_from_list_uses_first_item():
    assert extract_json_pii('[{"username": "alice"}, {"username": "bob"}]') == "username: alice"


def test_extract_json_pii_none_when_no_pii_key():
    assert extract_json_pii('{"id": 42, "status": "active"}') is None


def test_extract_json_pii_none_on_invalid_json():
    assert extract_json_pii("not json") is None


def test_extract_html_snippet_from_title():
    assert extract_html_snippet("<html><head><title>My Account</title></head></html>") == "My Account"


def test_extract_html_snippet_from_heading_when_no_title():
    assert extract_html_snippet("<html><body><h1>Welcome, Bob</h1></body></html>") == "Welcome, Bob"


def test_extract_html_snippet_none_when_neither_present():
    assert extract_html_snippet("<html><body>plain text</body></html>") is None


def test_extract_data_snippet_prefers_json_pii_for_json_response():
    response = _response('{"email": "victim@example.com"}')
    assert extract_data_snippet(response) == "email: victim@example.com"


def test_extract_data_snippet_falls_back_to_html():
    response = _response("<html><head><title>Dashboard</title></head></html>", content_type="text/html")
    assert extract_data_snippet(response) == "Dashboard"
