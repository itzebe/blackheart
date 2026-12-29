"""A compressed body is not text: a server that gzips unasked must be decoded.

Measured on jumpseller.com: CloudFront answered `content-encoding: gzip` while
the client sent no `Accept-Encoding`, so a 73 KB page arrived as 14 KB of gzip
bytes, the crawl found zero links, and every signature/reflection check ran
against binary noise -- a false negative invented by the client, not the site.
"""

import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

from blackheart.web.gate import get


class _AlwaysGzip(BaseHTTPRequestHandler):
    """Compresses regardless of what the client asked for, like CloudFront here."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = gzip.compress(b'<!DOCTYPE html><a href="/contact/">contact</a>')
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _HonoursIdentity(BaseHTTPRequestHandler):
    """A well-behaved server: no compression when the client asks for identity."""

    saw_encoding = None

    def log_message(self, *a):
        pass

    def do_GET(self):
        type(self).saw_encoding = self.headers.get("Accept-Encoding")
        body = b"<html>plain</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}/"
    return server, base


def test_a_body_gzipped_without_being_asked_is_decoded():
    server, base = _serve(_AlwaysGzip)
    try:
        status, headers, body = get(base)
    finally:
        server.shutdown()
    assert status == 200
    assert body.startswith(b"<!DOCTYPE html>"), body[:20]
    assert b'href="/contact/"' in body


def test_the_client_asks_for_identity():
    server, base = _serve(_HonoursIdentity)
    try:
        get(base)
    finally:
        server.shutdown()
    assert _HonoursIdentity.saw_encoding == "identity"
