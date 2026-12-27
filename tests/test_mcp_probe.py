"""The MCP probe calls one read-only tool only after every gate clears."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from blackheart.mcp.probe import probe
from blackheart.mcp.study import McpAuthorization


class _Handler(BaseHTTPRequestHandler):
    methods: list[str] = []
    calls: list[dict] = []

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

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        method = body.get("method")
        self.methods.append(method)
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
                "result": {"tools": [
                    {"name": "read_issue",
                     "annotations": {"readOnlyHint": True}},
                    {"name": "write_issue",
                     "annotations": {"readOnlyHint": False}},
                ]},
            })
        elif method == "tools/call":
            self.calls.append(body)
            self._send(200, {
                "jsonrpc": "2.0", "id": body.get("id"),
                "result": {"content": [{"type": "text", "text": "ok"}]},
            })
        else:
            self._send(400, {"error": "method not allowed"})


def _server():
    class Handler(_Handler):
        pass

    Handler.methods = []
    Handler.calls = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    return httpd, Handler, base


def _authorization(tmp_path, scope: str) -> McpAuthorization:
    path = tmp_path / "authorization.json"
    path.write_text(json.dumps({
        "program": "test-program",
        "authorized_by": "operator",
        "in_scope": [scope],
    }), encoding="utf-8")
    return McpAuthorization.load(path)


def test_probe_refuses_without_the_explicit_flag(tmp_path):
    httpd, handler, base = _server()
    try:
        result = probe(base + "/mcp", _authorization(tmp_path, base),
                       token="secret", tool="read_issue")
        assert result.status == "BLOCKED"
        assert handler.methods == []
        assert handler.calls == []
        assert "--allow-tool-call" in result.reasons[0]
    finally:
        httpd.shutdown()


def test_probe_calls_one_read_only_tool(tmp_path):
    httpd, handler, base = _server()
    try:
        result = probe(base + "/mcp", _authorization(tmp_path, base),
                       token="secret", tool="read_issue",
                       arguments={"tenant": "a"}, allow_tool_call=True)
        assert result.status == "PASS"
        assert handler.calls
        call = handler.calls[0]
        assert call["params"]["name"] == "read_issue"
        assert call["params"]["arguments"] == {"tenant": "a"}
        assert "tools/call" in handler.methods
    finally:
        httpd.shutdown()


def test_probe_refuses_a_tool_not_annotated_read_only(tmp_path):
    httpd, handler, base = _server()
    try:
        result = probe(base + "/mcp", _authorization(tmp_path, base),
                       token="secret", tool="write_issue", allow_tool_call=True)
        assert result.status == "BLOCKED"
        assert handler.calls == []
        assert "readOnlyHint" in result.reasons[0]
    finally:
        httpd.shutdown()


def test_probe_requires_a_token_before_network(tmp_path):
    httpd, handler, base = _server()
    try:
        result = probe(base + "/mcp", _authorization(tmp_path, base),
                       token="", tool="read_issue", allow_tool_call=True)
        assert result.status == "BLOCKED"
        assert handler.methods == []
        assert "token" in result.reasons[0]
    finally:
        httpd.shutdown()


def test_probe_refuses_an_out_of_scope_url_before_network(tmp_path):
    httpd, handler, base = _server()
    try:
        result = probe(base + "/mcp", _authorization(tmp_path, "http://other.example"),
                       token="secret", tool="read_issue", allow_tool_call=True)
        assert result.status == "BLOCKED"
        assert handler.methods == []
    finally:
        httpd.shutdown()


def test_probe_reports_an_unknown_tool_without_calling(tmp_path):
    httpd, handler, base = _server()
    try:
        result = probe(base + "/mcp", _authorization(tmp_path, base),
                       token="secret", tool="missing", allow_tool_call=True)
        assert result.status == "INCOMPLETE"
        assert handler.calls == []
    finally:
        httpd.shutdown()


def test_probe_never_puts_the_token_in_its_report(tmp_path):
    httpd, handler, base = _server()
    try:
        result = probe(base + "/mcp", _authorization(tmp_path, base),
                       token="super-secret-token", tool="read_issue",
                       allow_tool_call=True)
        assert "super-secret-token" not in json.dumps(result.to_dict())
    finally:
        httpd.shutdown()


def test_cli_probe_uses_the_env_token_and_reports_pass(tmp_path, monkeypatch, capsys):
    from blackheart.cli import main

    httpd, handler, base = _server()
    try:
        path = tmp_path / "authorization.json"
        path.write_text(json.dumps({
            "program": "test-program", "authorized_by": "operator",
            "in_scope": [base],
        }), encoding="utf-8")
        monkeypatch.setenv("BLACKHEART_MCP_TOKEN", "secret")
        code = main([
            "mcp", "probe", "--url", base + "/mcp",
            "--authorization", str(path), "--tool", "read_issue",
            "--arg", "tenant=a", "--allow-tool-call", "--json",
        ])
        payload = json.loads(capsys.readouterr().out)
        assert code == 0
        assert payload["status"] == "PASS"
        assert payload["arguments"] == {"tenant": "a"}
        assert handler.calls
    finally:
        httpd.shutdown()
