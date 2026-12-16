import http.server
import socketserver
import threading

from cyberlens.core.vhost_probe import _parse_response, fetch_with_host_override


def test_parse_response_extracts_status_and_body():
    raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>hi</html>"
    status, body = _parse_response(raw)
    assert status == 200
    assert body == "<html>hi</html>"


def test_parse_response_handles_empty_bytes():
    assert _parse_response(b"") == (None, "")


def test_parse_response_handles_malformed_status_line():
    status, body = _parse_response(b"not even http\r\n\r\nbody")
    assert status is None
    assert body == "body"


async def test_fetch_with_host_override_sends_given_host_header():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(f"Host seen: {self.headers.get('Host')}".encode())

        def log_message(self, *args):
            pass

    httpd = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        status, body = await fetch_with_host_override("127.0.0.1", port, "http", "dev.example.test")
    finally:
        httpd.shutdown()
        thread.join(timeout=2)

    assert status == 200
    assert body == "Host seen: dev.example.test"


async def test_fetch_with_host_override_returns_none_on_connection_failure():
    status, body = await fetch_with_host_override("127.0.0.1", 1, "http", "dev.example.test")
    assert status is None
    assert body == ""
