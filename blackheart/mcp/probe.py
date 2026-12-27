"""An explicit, read-only MCP tool probe.

This is deliberately separate from :mod:`blackheart.mcp.study`, which never
calls a tool. A probe performs one ``tools/call`` and only when all of these
hold: the URL is inside the operator's authorization, ``--allow-tool-call`` was
given, a bearer token is present, and the listed tool carries
``annotations.readOnlyHint == true``. Anything else is ``BLOCKED`` before the
call. A successful call is an observation, never a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .study import (
    PROTOCOL_VERSION,
    McpAuthorization,
    McpAuthorizationError,
    _header,
    _json_body,
    _origin,
    _request,
)


@dataclass
class McpProbe:
    url: str
    tool: str
    status: str = "INCOMPLETE"          # PASS / FAIL / BLOCKED / INCOMPLETE
    reasons: list[str] = field(default_factory=list)
    arguments: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] = field(default_factory=dict)
    tools: list[dict[str, Any]] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "tool": self.tool,
            "status": self.status,
            "reasons": list(self.reasons),
            "arguments": dict(self.arguments),
            "result": dict(self.result),
            "tools": list(self.tools),
            "methods": list(self.methods),
            "evidence": list(self.evidence),
            "note": (
                "one read-only tools/call, explicitly authorized; a PASS is an "
                "observation, never a confirmed finding. No write tool is called."
            ),
        }


def _rpc(probe: McpProbe, body: dict[str, Any], *, token: str,
         timeout: float, session: str = "") -> tuple[dict[str, Any], dict[str, str]]:
    headers = {"Authorization": f"Bearer {token}"}
    if session:
        headers["Mcp-Session-Id"] = session
    try:
        status, response_headers, raw = _request(
            probe.url, method="POST", body=body, headers=headers, timeout=timeout)
    except ConnectionError as exc:
        probe.reasons.append(f"JSON-RPC {body.get('method')}: unreachable ({exc})")
        return {}, {}
    probe.methods.append(str(body.get("method", "")))
    probe.evidence.append({"kind": "POST", "method": body.get("method"),
                           "status": status})
    if status >= 400:
        probe.reasons.append(f"JSON-RPC {body.get('method')}: HTTP {status}")
        return {}, {}
    return _json_body(raw), response_headers


def probe(
    url: str,
    authorization: McpAuthorization,
    *,
    token: str,
    tool: str,
    arguments: Optional[dict[str, Any]] = None,
    allow_tool_call: bool = False,
    timeout: float = 10.0,
) -> McpProbe:
    """Call one listed read-only tool, or refuse before the call."""
    try:
        origin = _origin(url)
    except McpAuthorizationError as exc:
        result = McpProbe(url=url, tool=tool)
        result.status = "BLOCKED"
        result.reasons.append(str(exc))
        return result
    result = McpProbe(url=url, tool=tool, arguments=dict(arguments or {}))
    if not authorization.allows(url):
        result.status = "BLOCKED"
        result.reasons.append(
            f"{origin} is not in the authorization's in_scope; no request was made")
        return result
    if not allow_tool_call:
        result.status = "BLOCKED"
        result.reasons.append(
            "an MCP tool call requires the explicit --allow-tool-call flag; "
            "no request was made")
        return result
    if not token:
        result.status = "BLOCKED"
        result.reasons.append(
            "no bearer token supplied (set BLACKHEART_MCP_TOKEN or --token-env); "
            "no request was made")
        return result

    init, headers = _rpc(result, {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                   "clientInfo": {"name": "blackheart-probe", "version": "0.1"}},
    }, token=token, timeout=timeout)
    session = _header(headers, "Mcp-Session-Id")
    if init.get("error"):
        result.status = "INCOMPLETE"
        result.reasons.append(f"initialize refused: {init['error']}")
        return result
    _rpc(result, {"jsonrpc": "2.0", "method": "notifications/initialized"},
         token=token, timeout=timeout, session=session)
    listing, _ = _rpc(result, {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                               "params": {}}, token=token, timeout=timeout,
                      session=session)
    tools = (listing.get("result") or {}).get("tools") or []
    result.tools = [t for t in tools if isinstance(t, dict)]
    if listing.get("error"):
        result.status = "INCOMPLETE"
        result.reasons.append(f"tools/list refused: {listing['error']}")
        return result
    definition = next((t for t in result.tools if t.get("name") == tool), None)
    if definition is None:
        result.status = "INCOMPLETE"
        result.reasons.append(f"tool {tool!r} is not listed; it was not called")
        return result
    annotations = definition.get("annotations") or {}
    if annotations.get("readOnlyHint") is not True:
        result.status = "BLOCKED"
        result.reasons.append(
            f"tool {tool!r} is not annotated readOnlyHint=true; it was not called")
        return result

    call, _ = _rpc(result, {
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": tool, "arguments": result.arguments},
    }, token=token, timeout=timeout, session=session)
    result.result = call
    if call.get("error"):
        result.status = "FAIL"
        result.reasons.append(f"tools/call returned an error: {call['error']}")
    elif call.get("result") is not None:
        result.status = "PASS"
        result.reasons.append("the read-only tool returned a result")
    else:
        result.status = "INCOMPLETE"
        result.reasons.append("tools/call returned no result and no error")
    return result
