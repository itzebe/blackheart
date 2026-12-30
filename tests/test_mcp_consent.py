"""MCP consent coverage: a state-changing tool with no confirmation gate.

The measurement is a real server's `tools/list` (whitebit-exchange/whitebit-mcp,
118 tools) captured verbatim in the fixture. The server states "R-01: Financial
tools -- require explicit user confirmation (HITL)" and implements it with a
hand-maintained set of method names, so the audit must find the methods that set
missed and must not invent one from a read whose name contains a write verb.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


from blackheart.cli import main
from blackheart.mcp.consent import (
    CONSENT_PARAM_NAMES,
    ConsentReport,
    audit_file,
    audit_tools,
    audit_url,
    consent_gate,
    is_state_changing,
    render,
)
from blackheart.mcp.study import McpAuthorization

FIXTURE = "tests/fixtures/mcp_tools/whitebit_mcp_tools.json"


def _fixture():
    return json.load(open(FIXTURE, encoding="utf-8"))


def _tool(name: str, **props: str) -> dict:
    return {"name": name,
            "inputSchema": {"type": "object",
                            "properties": {k: {"type": v} for k, v in props.items()}}}


def test_the_fund_releasing_tool_is_flagged_and_its_gated_sibling_is_not():
    report = audit_tools(_fixture())
    ungated = {t.name for t in report.ungated}
    assert "sub_account__confirm_sub_account_withdrawal" in ungated
    assert "withdraw__create_withdraw" not in ungated
    assert report.status == "CONSENT_GAPS"
    assert report.exit_code == 2


def test_the_credential_minting_tools_are_flagged():
    ungated = {t.name for t in audit_tools(_fixture()).ungated}
    for name in ("sub_account_api_keys__create_sub_account_api_key",
                 "sub_account_api_keys__reset_sub_account_api_key",
                 "sub_account_api_keys__edit_sub_account_api_key",
                 "sub_account_api_keys__create_sub_account_api_key_ip_address",
                 "spot_trading__cancel_bulk_orders"):
        assert name in ungated


def test_a_read_whose_name_contains_a_write_verb_is_not_a_lead():
    report = audit_tools(_fixture())
    by_name = {t.name: t for t in report.tools}
    for name in ("deposit__get_deposit_address",
                 "main_account__get_deposit_withdraw_history",
                 "sub_account__get_sub_account_transfer_history",
                 "spot_trading__get_kill_switch_status"):
        assert by_name[name].state_changing is False, name
    assert all(not t.ungated for t in report.tools
               if t.name.startswith(("get_", "main_account__get_")))


def test_the_gate_is_a_boolean_and_a_string_named_confirmed_is_not_one():
    assert consent_gate(_tool("x__create_order", confirmed="boolean")) == "confirmed"
    assert consent_gate(_tool("x__create_order", confirmed="string")) is None
    assert consent_gate(_tool("x__create_order", confirm="boolean")) == "confirm"
    assert consent_gate(_tool("x__create_order", amount="string")) is None
    assert CONSENT_PARAM_NAMES >= {"confirmed", "confirm", "approval"}


def test_a_fully_gated_surface_is_complete():
    payload = {"tools": [_tool("spot__create_order", confirmed="boolean"),
                         _tool("account__get_balance")]}
    report = audit_tools(payload)
    assert report.status == "CONSENT_COMPLETE"
    assert report.exit_code == 0


def test_a_read_only_surface_has_nothing_to_gate():
    report = audit_tools({"tools": [_tool("market__get_ticker"),
                                    _tool("market__list_symbols")]})
    assert report.status == "CONSENT_COMPLETE"
    assert report.ungated == []


def test_an_empty_payload_is_never_clean():
    for payload in ({}, {"tools": []}, [], {"result": {"tools": []}}, None):
        report = audit_tools(payload)
        assert report.status == "NO_TOOLS"
        assert report.exit_code == 2


def test_every_payload_shape_is_read():
    tools = [_tool("spot__create_order")]
    assert audit_tools(tools).ungated[0].name == "spot__create_order"
    assert audit_tools({"tools": tools}).ungated[0].name == "spot__create_order"
    assert audit_tools({"result": {"tools": tools}}).ungated[0].name == "spot__create_order"


def test_an_unclassifiable_name_is_not_guessed_into_a_lead():
    assert is_state_changing("spot__foobar") is False
    assert is_state_changing("spot__create_order") is True
    assert is_state_changing("spot__createOrder") is True
    assert is_state_changing("spot__get_order_history") is False


def test_the_render_names_the_status_and_every_gap():
    report: ConsentReport = audit_tools(_fixture())
    text = "\n".join(render(report))
    assert "CONSENT_GAPS" in text
    assert "sub_account__confirm_sub_account_withdrawal" in text
    assert "not a finding" in text


def test_the_cli_exits_2_on_gaps_and_0_on_a_complete_surface(tmp_path, capsys):
    assert main(["mcp", "consent", "--tools", FIXTURE]) == 2
    assert "CONSENT_GAPS" in capsys.readouterr().out

    complete = tmp_path / "complete.json"
    complete.write_text(json.dumps(
        {"tools": [_tool("spot__create_order", confirmed="boolean")]}))
    assert main(["mcp", "consent", "--tools", str(complete)]) == 0
    assert "CONSENT_COMPLETE" in capsys.readouterr().out


def test_the_cli_refuses_an_unreadable_file(tmp_path, capsys):
    assert main(["mcp", "consent", "--tools", str(tmp_path / "absent.json")]) == 2
    assert "mcp consent" in capsys.readouterr().err


def test_the_fixture_is_the_real_capture():
    doc = _fixture()
    assert doc["source"].startswith("whitebit-exchange/whitebit-mcp@")
    assert len(doc["tools"]) >= 100
    names = {t["name"] for t in doc["tools"]}
    assert "sub_account__confirm_sub_account_withdrawal" in names
    assert audit_file(FIXTURE).status == "CONSENT_GAPS"


class _McpServer:
    """A loopback MCP endpoint that answers initialize and tools/list only.

    It records every POST, so a test can assert that a refused study sent none.
    """

    def __init__(self, tools: list[dict]) -> None:
        self.tools = tools
        self.posts: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: D401 -- quiet server
                pass

            def _send(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                self._send(404, {"error": "no metadata"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                method = str(body.get("method", ""))
                outer.posts.append(method)
                if method == "initialize":
                    self._send(200, {"jsonrpc": "2.0", "id": body.get("id"),
                                     "result": {"protocolVersion": "2025-06-18",
                                                "capabilities": {},
                                                "serverInfo": {"name": "fixture"}}})
                elif method == "tools/list":
                    self._send(200, {"jsonrpc": "2.0", "id": body.get("id"),
                                     "result": {"tools": outer.tools}})
                else:
                    self._send(202, {})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_McpServer":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}/mcp"


def _authorization(tmp_path, url: str) -> McpAuthorization:
    path = tmp_path / "authorization.json"
    path.write_text(json.dumps({"program": "local fixture", "authorized_by": "test",
                                "in_scope": [url]}))
    return McpAuthorization.load(path)


def test_a_live_read_audits_what_the_server_lists(tmp_path):
    tools = [_tool("spot__create_order", confirmed="boolean"),
             _tool("sub_account__confirm_sub_account_withdrawal", id="string")]
    with _McpServer(tools) as server:
        report = audit_url(server.url, _authorization(tmp_path, server.url))
    assert report.status == "CONSENT_GAPS"
    assert [t.name for t in report.ungated] == [
        "sub_account__confirm_sub_account_withdrawal"]
    assert report.source == f"url:{server.url}"
    assert any(note.startswith("study status") for note in report.notes)
    # read-only: initialize and tools/list, never a tools/call
    assert server.posts == ["initialize", "notifications/initialized", "tools/list"]


def test_a_live_read_of_a_gated_surface_is_complete(tmp_path):
    with _McpServer([_tool("spot__create_order", confirmed="boolean")]) as server:
        report = audit_url(server.url, _authorization(tmp_path, server.url))
    assert report.status == "CONSENT_COMPLETE"
    assert report.exit_code == 0


def test_a_url_outside_the_authorization_is_blocked_before_any_request(tmp_path):
    with _McpServer([_tool("spot__create_order")]) as server:
        elsewhere = McpAuthorization.load(_write(tmp_path, ["https://example.invalid"]))
        report = audit_url(server.url, elsewhere)
    assert report.status == "BLOCKED"
    assert report.exit_code == 2
    assert server.posts == []
    assert any("not in the authorization" in note for note in report.notes)


def test_an_unreachable_server_is_blocked_not_an_empty_surface(tmp_path):
    report = audit_url("http://127.0.0.1:1/mcp",
                       McpAuthorization.load(_write(tmp_path, ["http://127.0.0.1:1"])))
    assert report.status == "BLOCKED"
    assert report.status != "NO_TOOLS"


def _write(tmp_path, scope: list[str]) -> str:
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({"program": "local", "authorized_by": "test",
                                "in_scope": scope}))
    return str(path)


def test_the_cli_reads_a_live_server_and_refuses_a_bare_url(tmp_path, capsys):
    tools = [_tool("sub_account__confirm_sub_account_withdrawal", id="string")]
    with _McpServer(tools) as server:
        auth = _write(tmp_path, [server.url])
        assert main(["mcp", "consent", "--url", server.url,
                     "--authorization", auth]) == 2
        assert "sub_account__confirm_sub_account_withdrawal" in capsys.readouterr().out

    assert main(["mcp", "consent", "--url", "http://127.0.0.1:1/mcp"]) == 2
    assert "--authorization" in capsys.readouterr().err
    assert main(["mcp", "consent", "--tools", FIXTURE,
                 "--url", "http://127.0.0.1:1/mcp"]) == 2
    assert "exactly one" in capsys.readouterr().err
