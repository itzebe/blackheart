"""The MCP study is read-only and refuses an unauthorized URL before network."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackheart.mcp.study import (McpAuthorization, McpAuthorizationError, study)


class _Handler(BaseHTTPRequestHandler):
    reflect = True
    methods: list[str] = []
    requests: list[tuple[str, str]] = []

    def log_message(self, *args):  # noqa: ANN002
        pass

    def _send(self, code, payload=None, headers=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self.requests.append(("GET", self.path))
        host = self.headers.get("Host", "")
        if self.path == "/.well-known/oauth-protected-resource":
            self._send(200, {"resource": f"http://{host}/mcp",
                             "authorization_servers": [f"http://{host}"],
                             "scopes_supported": ["read"]})
        elif self.path == "/.well-known/oauth-authorization-server":
            self._send(200, {"issuer": f"http://{host}",
                             "authorization_endpoint": f"http://{host}/authorize",
                             "token_endpoint": f"http://{host}/token",
                             "code_challenge_methods_supported": ["S256"]})
        elif self.path == "/mcp":
            allow = "https://evil.example" if self.reflect else "https://app.example"
            self._send(200, {"ok": True},
                       {"Access-Control-Allow-Origin": allow,
                        "Access-Control-Allow-Credentials": "true"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        method = body.get("method")
        self.methods.append(method)
        self.requests.append(("POST", method))
        if method == "initialize":
            self._send(200, {
                "jsonrpc": "2.0", "id": body.get("id"),
                "result": {"protocolVersion": "2025-06-18",
                           "capabilities": {"tools": {}},
                           "serverInfo": {"name": "fake"}},
            }, {"Mcp-Session-Id": "s1"})
        elif method == "notifications/initialized":
            self._send(202)
        elif method == "tools/list":
            self._send(200, {
                "jsonrpc": "2.0", "id": body.get("id"),
                "result": {"tools": [{"name": "read_issue",
                                      "annotations": {"readOnlyHint": True}}]},
            })
        else:
            self._send(400, {"error": "method not allowed"})


def _server(reflect: bool = True):
    class Handler(_Handler):
        pass

    Handler.reflect = reflect
    Handler.methods = []
    Handler.requests = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    return httpd, Handler, base


def _authorization(tmp_path, base: str):
    path = tmp_path / "authorization.json"
    path.write_text(json.dumps({
        "program": "test-program",
        "authorized_by": "operator",
        "in_scope": [base],
    }), encoding="utf-8")
    return path


def test_study_reads_metadata_cors_and_tools_without_calling_one(tmp_path):
    httpd, handler, base = _server(reflect=True)
    try:
        result = study(base + "/mcp",
                       McpAuthorization.load(_authorization(tmp_path, base)),
                       timeout=2)
    finally:
        httpd.shutdown()
    assert result.status == "PASS", result.reasons
    assert [t["name"] for t in result.tools] == ["read_issue"]
    assert result.metadata["scopes_supported"] == ["read"]
    assert result.authorization_server["issuer"] == base
    assert result.cors["reflected"] is True
    assert "tools/call" not in handler.methods
    assert "initialize" in handler.methods and "tools/list" in handler.methods


def test_a_guarded_resource_does_not_reflect_the_probe_origin(tmp_path):
    httpd, handler, base = _server(reflect=False)
    try:
        result = study(base + "/mcp",
                       McpAuthorization.load(_authorization(tmp_path, base)),
                       timeout=2)
    finally:
        httpd.shutdown()
    assert result.status == "PASS", result.reasons
    assert result.cors["reflected"] is False
    assert result.cors["allow_origin"] == "https://app.example"


def test_an_unauthorized_url_makes_no_request(tmp_path):
    httpd, handler, base = _server()
    try:
        authorization = McpAuthorization(
            program="p", authorized_by="me", in_scope=("https://other.example",))
        result = study(base + "/mcp", authorization, timeout=2)
    finally:
        httpd.shutdown()
    assert result.status == "BLOCKED"
    assert handler.requests == []
    assert "no request was made" in result.reasons[0]


def test_a_non_http_url_is_blocked():
    authorization = McpAuthorization(
        program="p", authorized_by="me", in_scope=("https://other.example",))
    result = study("file:///etc/passwd", authorization)
    assert result.status == "BLOCKED"


def test_authorization_requires_program_authorizer_and_scope(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"program": "", "authorized_by": "me",
                                "in_scope": []}), encoding="utf-8")
    with pytest.raises(McpAuthorizationError):
        McpAuthorization.load(path)


def test_cli_reports_the_study_as_json(tmp_path, capsys):
    from blackheart.cli import main

    httpd, handler, base = _server(reflect=True)
    try:
        code = main(["mcp", "study", "--url", base + "/mcp", "--authorization",
                     str(_authorization(tmp_path, base)), "--json", "--timeout", "2"])
    finally:
        httpd.shutdown()
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["status"] == "PASS"
    assert payload["tools"][0]["name"] == "read_issue"
    assert "tools/call" not in handler.methods
    assert "no tool is called" in payload["note"]
