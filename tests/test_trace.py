"""The offline execution tracer over the local EVM (``blackheart.trace``).

A trace is a description of one message, never a finding. These tests pin that
the machine's call tree, storage writes, logs, state diff and value flow survive
the trip through the renderer, and that a revert is reported as a revert.
"""

from blackheart.trace import render_markdown, trace_message


def _addr(value: int) -> str:
    return f"0x{value:040x}"


def test_a_storage_write_is_traced():
    # SSTORE(key=0, value=42); STOP
    code = bytes.fromhex("602a60005500")
    result = trace_message(code)
    assert result["succeeded"] is True
    assert result["halt"] == "STOP"
    diff = result["state_diff"]
    assert diff, result
    assert {"slot": "0", "from": 0, "to": 42} in diff[0]["storage"]
    # The executing frame records the write it made.
    assert result["frame"]["writes"]
    assert any(int(w.get("slot", -1)) == 0 for w in result["frame"]["writes"])


def test_a_revert_is_not_success():
    # REVERT(offset=0, size=0)
    code = bytes.fromhex("60006000fd")
    result = trace_message(code)
    assert result["succeeded"] is False
    assert result["halt"] == "REVERT"


def test_a_log_is_traced():
    # LOG1(topic=1, size=0, offset=0); STOP
    code = bytes.fromhex("600160006000a100")
    result = trace_message(code)
    logs = result["frame"]["logs"]
    assert logs, result
    assert logs[0]["topics"] == ["0x" + "0" * 63 + "1"]
    assert logs[0]["data"] == "0x"


def test_value_flow_records_the_message_value():
    code = bytes.fromhex("00")  # STOP
    result = trace_message(code, value=7, caller=0xA11CE, address=0xC0DE)
    assert result["value_flow"] == [
        {"depth": 0, "from": _addr(0xA11CE), "to": _addr(0xC0DE), "value": 7}
    ]


def test_a_value_carrying_call_is_attributed_to_the_caller():
    # CALL(gas=0xffff, to=0x0b, value=1, ...); STOP. The contract is funded by
    # ``msg.value`` and forwards it, so both hops appear in the value flow.
    code = bytes.fromhex("60006000600060006001600b61fffff100")
    result = trace_message(code, value=1, address=0xC0DE)
    flow = result["value_flow"]
    assert {"depth": 0, "from": _addr(0xA11CE), "to": _addr(0xC0DE),
            "value": 1} in flow
    assert {"depth": 1, "from": _addr(0xC0DE), "to": _addr(0x0B),
            "value": 1} in flow
    # The forwarded value reached a codeless account and succeeded.
    child = result["frame"]["children"][0]
    assert child["value"] == 1 and child["succeeded"] is True


def test_render_markdown_has_the_sections():
    code = bytes.fromhex("602a60005500")
    text = render_markdown(trace_message(code))
    for section in ("# Execution trace", "## Summary", "## Call tree",
                    "## Value flow", "## State diff"):
        assert section in text
    # The write is visible in the rendered trace, not only in the JSON.
    assert "write" in text
