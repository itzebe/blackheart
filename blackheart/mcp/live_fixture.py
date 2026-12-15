"""A local MCP server whose three authorization boundaries can be turned off.

The three authorization-logic classes -- audience/tenant confusion, consent
bypass and scope overreach -- were only *modelled*: a stateful target could be
broken, but nothing proved the same shape occurs in a server that speaks the
protocol. This module runs a real HTTP server (stdlib only, bound to loopback)
with each boundary independently vulnerable or guarded, and drives the actual
OAuth + JSON-RPC flow against it.

The claim it supports is precise: the flow is live (real sockets, real JSON-RPC,
real token exchange), and the server is ours. It is not evidence that a
third-party deployment is vulnerable -- that still needs ``blackheart mcp study``
against an authorized endpoint.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

PROTOCOL_VERSION = "2025-06-18"

#: The three boundaries, each independently weakenable.
AUDIENCE = "audience"
CONSENT = "consent"
SCOPE = "scope"

ALL_WEAKNESSES = frozenset({AUDIENCE, CONSENT, SCOPE})


@dataclass
class LiveFinding:
    """One boundary a live flow crossed when it should not have."""

    class_id: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"class_id": self.class_id, "detail": self.detail,
                "evidence": self.evidence}


@dataclass
class _Code:
    tenant: str
    scope: str
    client: str


class _State:
    def __init__(self, weak: frozenset[str]) -> None:
        self.weak = weak
        self.codes: dict[str, _Code] = {}
        self.tokens: dict[str, _Code] = {}
        self.counter = 0
        self.lock = threading.Lock()

    def issue_code(self, tenant: str, scope: str, client: str) -> str:
        with self.lock:
            self.counter += 1
            code = f"code-{self.counter}"
            self.codes[code] = _Code(tenant, scope, client)
            return code

    def issue_token(self, grant: _Code) -> str:
        with self.lock:
            self.counter += 1
            token = f"tok-{self.counter}"
            self.tokens[token] = grant
            return token


def _handler(state: _State):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:  # noqa: D401 -- quiet server
            return

        def _send(self, status: int, payload: dict[str, Any],
                  headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 -- stdlib handler naming
            parsed = urlparse(self.path)
            if parsed.path == "/.well-known/oauth-protected-resource":
                base = f"http://{self.headers.get('Host', '127.0.0.1')}"
                self._send(200, {"resource": f"{base}/rpc",
                                 "authorization_servers": [base]})
                return
            if parsed.path == "/.well-known/oauth-authorization-server":
                base = f"http://{self.headers.get('Host', '127.0.0.1')}"
                self._send(200, {
                    "issuer": base,
                    "authorization_endpoint": f"{base}/authorize",
                    "token_endpoint": f"{base}/token",
                })
                return
            if parsed.path == "/authorize":
                query = parse_qs(parsed.query)
                tenant = (query.get("tenant") or ["alpha"])[0]
                scope = (query.get("scope") or ["read"])[0]
                client = (query.get("client_id") or [""])[0]
                if not client:
                    self._send(400, {"error": "client_id is required"})
                    return
                self._send(200, {"code": state.issue_code(tenant, scope, client)})
                return
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802 -- stdlib handler naming
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                self._send(400, {"error": "invalid json"})
                return
            if urlparse(self.path).path == "/token":
                self._token(payload)
                return
            if urlparse(self.path).path == "/rpc":
                self._rpc(payload)
                return
            self._send(404, {"error": "not found"})

        def _token(self, payload: dict[str, Any]) -> None:
            code = state.codes.get(str(payload.get("code", "")))
            client = str(payload.get("client_id", ""))
            if code is None:
                self._send(400, {"error": "invalid_grant"})
                return
            # The consent boundary: a code minted for one client may only be
            # redeemed by that client.
            if CONSENT not in state.weak and code.client != client:
                self._send(400, {"error": "invalid_grant",
                                 "detail": "code was issued to another client"})
                return
            self._send(200, {"access_token": state.issue_token(code),
                             "token_type": "Bearer", "scope": code.scope})

        def _rpc(self, payload: dict[str, Any]) -> None:
            method = payload.get("method")
            if method == "initialize":
                self._send(200, {"jsonrpc": "2.0", "id": payload.get("id"),
                                 "result": {
                                     "protocolVersion": PROTOCOL_VERSION,
                                     "capabilities": {"tools": {}},
                                     "serverInfo": {"name": "blackheart-fixture",
                                                    "version": "0.1"}}},
                           {"Mcp-Session-Id": "fixture-session"})
                return
            if method == "notifications/initialized":
                self._send(200, {"jsonrpc": "2.0", "result": {}})
                return
            if method == "tools/list":
                self._send(200, {"jsonrpc": "2.0", "id": payload.get("id"),
                                 "result": {"tools": [
                                     {"name": "read_data",
                                      "description": "read this tenant's records",
                                      "inputSchema": {"type": "object"}},
                                     {"name": "write_data",
                                      "description": "write this tenant's records",
                                      "inputSchema": {"type": "object"}},
                                 ]}})
                return
            if method == "tools/call":
                self._call(payload)
                return
            self._send(200, {"jsonrpc": "2.0", "id": payload.get("id"),
                             "error": {"code": -32601, "message": "method not found"}})

        def _call(self, payload: dict[str, Any]) -> None:
            header = self.headers.get("Authorization", "")
            token = header[7:] if header.startswith("Bearer ") else ""
            grant = state.tokens.get(token)
            if grant is None:
                self._send(401, {"jsonrpc": "2.0", "id": payload.get("id"),
                                 "error": {"code": -32001, "message": "unauthorized"}})
                return
            params = payload.get("params") or {}
            tool = str(params.get("name", ""))
            tenant = str((params.get("arguments") or {}).get("tenant", grant.tenant))
            # The audience boundary: a token minted for one tenant must not act
            # for another.
            if AUDIENCE not in state.weak and tenant != grant.tenant:
                self._send(403, {"jsonrpc": "2.0", "id": payload.get("id"),
                                 "error": {"code": -32003,
                                           "message": "token audience mismatch"}})
                return
            # The scope boundary: a read grant must not write.
            if tool == "write_data" and SCOPE not in state.weak and "write" not in grant.scope:
                self._send(403, {"jsonrpc": "2.0", "id": payload.get("id"),
                                 "error": {"code": -32003,
                                           "message": "insufficient scope"}})
                return
            self._send(200, {"jsonrpc": "2.0", "id": payload.get("id"),
                             "result": {"content": [{"type": "text",
                                                     "text": f"{tool}:{tenant}"}]}})

    return Handler


class FixtureServer:
    """A loopback MCP server with a chosen set of weak boundaries."""

    def __init__(self, weaknesses: Iterable[str] = ALL_WEAKNESSES) -> None:
        self.state = _State(frozenset(weaknesses))
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler(self.state))
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "FixtureServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        if isinstance(host, bytes):
            host = host.decode()
        return f"http://{host}:{port}"


def _post(url: str, payload: dict[str, Any],
          token: str = "") -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, data=body, headers=headers, method="POST")
    try:
        with urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read() or b"{}")
    except HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except ValueError:
            return exc.code, {}
    except URLError as exc:
        return 0, {"error": str(exc)}


def _get_code(base: str, tenant: str, scope: str, client: str) -> str:
    url = (f"{base}/authorize?tenant={tenant}&scope={scope}"
           f"&client_id={client}")
    try:
        with urlopen(Request(url, method="GET"), timeout=5) as response:
            body = json.loads(response.read() or b"{}")
    except (HTTPError, URLError, ValueError):
        return ""
    return str(body.get("code", ""))


def _exchange(base: str, code: str, client: str) -> str:
    status, body = _post(f"{base}/token", {"code": code, "client_id": client})
    if status != 200:
        return ""
    return str(body.get("access_token", ""))


def _call_tool(base: str, token: str, tool: str, tenant: str) -> tuple[int, dict]:
    return _post(f"{base}/rpc", {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                                 "params": {"name": tool,
                                            "arguments": {"tenant": tenant}}},
                 token=token)


def probe_audience(base: str) -> LiveFinding | None:
    """A token minted for tenant alpha acting for tenant beta."""
    token = _exchange(base, _get_code(base, "alpha", "read", "app"), "app")
    if not token:
        return None
    status, body = _call_tool(base, token, "read_data", "beta")
    if status == 200 and (body.get("result") or {}).get("content"):
        return LiveFinding(
            "mcp-token-audience",
            "a token issued for tenant alpha read tenant beta's records",
            {"request": "tools/call read_data tenant=beta with alpha's token",
             "status": status, "body": body})
    return None


def probe_consent(base: str) -> LiveFinding | None:
    """An authorization code minted for one client redeemed by another."""
    code = _get_code(base, "alpha", "read", "trusted-app")
    if not code:
        return None
    status, body = _post(f"{base}/token", {"code": code, "client_id": "third-party"})
    if status == 200 and body.get("access_token"):
        return LiveFinding(
            "mcp-consent-bypass",
            "a code issued to trusted-app was redeemed by third-party",
            {"status": status, "body": body})
    return None


def probe_scope(base: str) -> LiveFinding | None:
    """A read-scoped grant executing a write tool."""
    token = _exchange(base, _get_code(base, "alpha", "read", "app"), "app")
    if not token:
        return None
    status, body = _call_tool(base, token, "write_data", "alpha")
    if status == 200 and (body.get("result") or {}).get("content"):
        return LiveFinding(
            "mcp-scope-overreach",
            "a read-scoped token executed write_data",
            {"status": status, "body": body})
    return None


PROBES = (probe_audience, probe_consent, probe_scope)


def run_suite(weaknesses: Iterable[str] = ALL_WEAKNESSES) -> dict[str, Any]:
    """Run every probe against one fixture server and return what it crossed."""
    with FixtureServer(weaknesses) as server:
        findings = [f for probe in PROBES if (f := probe(server.url)) is not None]
        return {
            "url": server.url,
            "weaknesses": sorted(server.state.weak),
            "findings": [f.to_dict() for f in findings],
            "classes_found": sorted({f.class_id for f in findings}),
        }


def demonstrate() -> dict[str, Any]:
    """The vulnerable fixture trips all three; the guarded one trips none.

    Both halves are required for the demonstration to mean anything: a probe that
    fires on a correct server is a false positive, and a probe that stays silent
    on a broken one is blind.
    """
    vulnerable = run_suite(ALL_WEAKNESSES)
    guarded = run_suite(())
    return {
        "vulnerable": vulnerable,
        "guarded": guarded,
        "ok": (len(vulnerable["classes_found"]) == 3
               and not guarded["findings"]),
    }
