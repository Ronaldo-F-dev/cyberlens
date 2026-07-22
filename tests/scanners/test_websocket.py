import respx
from httpx import Response

from cyberlens.scanners.websocket import WebSocketScanner
from tests.conftest import make_ctx


@respx.mock
async def test_handshake_without_auth_flagged(http_client):
    respx.get(url__regex=r"https://target\.test/socket\.io/\?.*").mock(
        return_value=Response(200, text='{"sid":"abc123","upgrades":["websocket"]}')
    )
    respx.get("https://target.test/socket.io/socket.io.js").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await WebSocketScanner().run(ctx)

    assert any(f.id == "websocket-handshake-no-auth" for f in output.findings)


@respx.mock
async def test_cors_wildcard_on_handshake_flagged(http_client):
    respx.get(url__regex=r"https://target\.test/socket\.io/\?.*").mock(
        return_value=Response(
            200,
            text='{"sid":"abc123"}',
            headers={"access-control-allow-origin": "*"},
        )
    )
    respx.get("https://target.test/socket.io/socket.io.js").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await WebSocketScanner().run(ctx)

    assert any(f.id == "websocket-cors-wildcard" for f in output.findings)


@respx.mock
async def test_client_script_version_disclosure_flagged(http_client):
    respx.get(url__regex=r"https://target\.test/socket\.io/\?.*").mock(
        return_value=Response(200, text='{"sid":"abc123"}')
    )
    respx.get("https://target.test/socket.io/socket.io.js").mock(
        return_value=Response(200, text="/* Socket.IO v4.8.3 */")
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await WebSocketScanner().run(ctx)

    assert any(f.id == "websocket-client-script-version-disclosure" for f in output.findings)
    assert ctx.tech_fingerprint["socketio_version"] == "4.8.3"


@respx.mock
async def test_no_socketio_no_findings(http_client):
    respx.get(url__regex=r"https://target\.test/socket\.io/\?.*").mock(return_value=Response(404))

    ctx = make_ctx("https://target.test/", http_client)
    output = await WebSocketScanner().run(ctx)

    assert not output.findings
