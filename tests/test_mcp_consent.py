"""MCP consent coverage: a state-changing tool with no confirmation gate.

The measurement is a real server's `tools/list` (whitebit-exchange/whitebit-mcp,
118 tools) captured verbatim in the fixture. The server states "R-01: Financial
tools -- require explicit user confirmation (HITL)" and implements it with a
hand-maintained set of method names, so the audit must find the methods that set
missed and must not invent one from a read whose name contains a write verb.
"""

from __future__ import annotations

import json


from blackheart.cli import main
from blackheart.mcp.consent import (
    CONSENT_PARAM_NAMES,
    ConsentReport,
    audit_file,
    audit_tools,
    consent_gate,
    is_state_changing,
    render,
)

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
