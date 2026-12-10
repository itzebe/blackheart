"""A read-only, authorization-gated study of a live MCP server.

The study answers the questions a bug-bounty triage asks before any tool is
called: is the resource's OAuth metadata published, does the protected resource
reflect an arbitrary ``Origin`` while allowing credentials, and what tools does
the server expose? It performs only ``GET`` requests and the JSON-RPC
``initialize`` / ``tools/list`` handshake. There is no ``tools/call`` in this
module, and a URL outside the operator's authorization is refused before any
network request is made.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..noise import paced

PROBE_ORIGIN = "https://evil.example"
PROTOCOL_VERSION = "2025-06-18"


class McpAuthorizationError(ValueError):
    """The authorization file is missing or does not authorize the URL."""


def _origin(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise McpAuthorizationError(f"not an http(s) URL: {url!r}")
    if "@" in parts.netloc:
        raise McpAuthorizationError("URL must not carry credentials")
    return f"{parts.scheme}://{parts.netloc}"


@dataclass(frozen=True)
class McpAuthorization:
    program: str
    authorized_by: str
    in_scope: tuple[str, ...]

    @classmethod
    def load(cls, path: str | Path) -> "McpAuthorization":
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        program = str(data.get("program", "")).strip()
        authorized_by = str(data.get("authorized_by", "")).strip()
        scope = tuple(str(s) for s in (data.get("in_scope") or []) if str(s).strip())
        if not program or not authorized_by or not scope:
            raise McpAuthorizationError(
                "authorization needs program, authorized_by and in_scope")
        return cls(program=program, authorized_by=authorized_by, in_scope=scope)

    def allows(self, url: str) -> bool:
        try:
            origin = _origin(url)
            allowed = {_origin(item) for item in self.in_scope}
        except McpAuthorizationError:
            return False
        return origin in allowed


@dataclass
class McpStudy:
    url: str
    origin: str
    status: str = "INCOMPLETE"          # PASS / BLOCKED / INCOMPLETE
    reasons: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    authorization_server: dict[str, Any] = field(default_factory=dict)
    tools: list[dict[str, Any]] = field(default_factory=list)
    cors: dict[str, Any] = field(default_factory=dict)
    methods: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "origin": self.origin,
            "status": self.status,
            "reasons": list(self.reasons),
            "metadata": dict(self.metadata),
            "authorization_server": dict(self.authorization_server),
            "tools": list(self.tools),
            "cors": dict(self.cors),
            "methods": list(self.methods),
            "evidence": list(self.evidence),
            "note": (
                "read-only study: initialize and tools/list only; no tool is called. "
                "A reflected Origin is a live lead, never a confirmed finding."
            ),
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _request(url: str, *, method: str = "GET", body: Optional[dict] = None,
             headers: Optional[dict[str, str]] = None,
             timeout: float = 10.0) -> tuple[int, dict[str, str], bytes]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("User-Agent", "blackheart-mcp-study")
    request.add_header("Accept", "application/json, text/event-stream")
    if body is not None:
        request.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    host = urllib.parse.urlsplit(url).hostname or url
    try:
        with paced(host):
            with _OPENER.open(request, timeout=timeout) as response:
                return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read() or b""
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ConnectionError(str(exc)) from exc


def _header(headers: dict[str, str], name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return ""


def _json_body(raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8", "replace").strip()
    if not text:
        return {}
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else {"value": value}
    except json.JSONDecodeError:
        pass
    # Streamable HTTP may answer as SSE: take the last data: JSON object.
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("data:"):
            try:
                value = json.loads(line[5:].strip())
                if isinstance(value, dict):
                    return value
            except json.JSONDecodeError:
                continue
    return {}


def _get_json(study: McpStudy, url: str, timeout: float) -> dict[str, Any]:
    try:
        status, _headers, raw = _request(url, timeout=timeout)
    except ConnectionError as exc:
        study.reasons.append(f"{url}: unreachable ({exc})")
        return {}
    study.evidence.append({"kind": "GET", "url": url, "status": status})
    if status != 200:
        study.reasons.append(f"{url}: HTTP {status}")
        return {}
    return _json_body(raw)


def _cors_probe(study: McpStudy, timeout: float) -> None:
    try:
        status, headers, _raw = _request(
            study.url, headers={"Origin": PROBE_ORIGIN}, timeout=timeout)
    except ConnectionError as exc:
        study.cors = {"status": "UNREACHABLE", "detail": str(exc)}
        study.reasons.append(f"CORS probe unreachable: {exc}")
        return
    allow_origin = _header(headers, "Access-Control-Allow-Origin")
    allow_credentials = _header(
        headers, "Access-Control-Allow-Credentials").lower() == "true"
    reflected = allow_origin in (PROBE_ORIGIN, "*") and allow_credentials
    study.cors = {
        "status": status,
        "allow_origin": allow_origin,
        "allow_credentials": allow_credentials,
        "reflected": reflected,
    }
    study.evidence.append({"kind": "CORS", "origin": PROBE_ORIGIN,
                           "status": status, "allow_origin": allow_origin,
                           "allow_credentials": allow_credentials})
    if reflected:
        study.reasons.append(
            "LEAD: the resource reflected an arbitrary Origin with credentials "
            "(the mcp-cors-credentials class); a live lead, not a finding")


def _rpc(study: McpStudy, body: dict[str, Any], timeout: float,
         session: str = "") -> tuple[dict[str, Any], dict[str, str]]:
    headers = {"Mcp-Session-Id": session} if session else {}
    try:
        status, response_headers, raw = _request(
            study.url, method="POST", body=body, headers=headers, timeout=timeout)
    except ConnectionError as exc:
        study.reasons.append(f"JSON-RPC {body.get('method')}: unreachable ({exc})")
        return {}, {}
    study.methods.append(str(body.get("method", "")))
    study.evidence.append({"kind": "POST", "method": body.get("method"),
                           "status": status})
    if status >= 400:
        study.reasons.append(f"JSON-RPC {body.get('method')}: HTTP {status}")
        return {}, {}
    return _json_body(raw), response_headers


def study(url: str, authorization: McpAuthorization, *, timeout: float = 10.0) -> McpStudy:
    """Study a live MCP server read-only. Refuses before network if unauthorized."""
    try:
        origin = _origin(url)
    except McpAuthorizationError as exc:
        result = McpStudy(url=url, origin="")
        result.status = "BLOCKED"
        result.reasons.append(str(exc))
        return result
    result = McpStudy(url=url, origin=origin)
    if not authorization.allows(url):
        result.status = "BLOCKED"
        result.reasons.append(
            f"{origin} is not in the authorization's in_scope; no request was made")
        return result

    result.metadata = _get_json(
        result, f"{origin}/.well-known/oauth-protected-resource", timeout)
    result.authorization_server = _get_json(
        result, f"{origin}/.well-known/oauth-authorization-server", timeout)
    _cors_probe(result, timeout)

    init, headers = _rpc(result, {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                   "clientInfo": {"name": "blackheart", "version": "0.1"}},
    }, timeout)
    session = _header(headers, "Mcp-Session-Id")
    if init.get("error"):
        result.reasons.append(f"initialize refused: {init['error']}")
    else:
        _rpc(result, {"jsonrpc": "2.0", "method": "notifications/initialized"},
             timeout, session=session)
        listing, _ = _rpc(result, {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                                   "params": {}}, timeout, session=session)
        tools = (listing.get("result") or {}).get("tools") or []
        result.tools = [t for t in tools if isinstance(t, dict)]
        if listing.get("error"):
            result.reasons.append(f"tools/list refused: {listing['error']}")

    if not result.metadata and not result.authorization_server:
        result.reasons.append("no OAuth protected-resource or authorization-server metadata")
    if not result.tools:
        result.reasons.append("no tools were listed")
    result.status = "PASS" if (result.metadata or result.authorization_server) \
        and result.tools else "INCOMPLETE"
    return result
