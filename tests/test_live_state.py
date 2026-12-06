"""Acceptance bar for live_state: read a real event object and seed a scenario."""

import pytest

from blackheart.live_state import (
    LiveObject, discover_objects, fill_scenario, scenario_values)


class FakeClient:
    def __init__(self, logs):
        self.logs = logs
        self.calls = []

    def call(self, method, params):
        self.calls.append((method, params))
        if method == "eth_getLogs":
            return self.logs
        raise AssertionError(f"unexpected method {method}")


def test_discover_decodes_topics_and_data():
    logs = [{
        "address": "0xabc",
        "topics": ["0xsig", "0xsession1", "0xuser"],
        "data": "0xdeadbeef",
        "blockNumber": "0x10",
        "transactionHash": "0xtx",
    }]
    client = FakeClient(logs)
    objs = discover_objects("http://x", "0xabc", "0xsig", client=client)
    assert len(objs) == 1
    obj = objs[0]
    assert obj.topic0 == "0xsig"
    assert obj.indexed() == ["0xsession1", "0xuser"]
    assert obj.data == "0xdeadbeef"
    assert obj.block == 16
    # The read is bounded and read-only: exactly one eth_getLogs, no send.
    assert [m for m, _ in client.calls] == ["eth_getLogs"]
    assert client.calls[0][1][0]["topics"] == ["0xsig"]


def test_discover_handles_empty_and_bounds_the_cap():
    assert discover_objects("http://x", "0xabc", "0xsig", client=FakeClient([])) == []
    logs = [{"topics": ["0xsig"], "data": "0x", "blockNumber": "0x1"}] * 5
    objs = discover_objects("http://x", "0xabc", "0xsig", max_logs=3,
                            client=FakeClient(logs))
    assert len(objs) == 3


def test_scenario_values_map_topics_and_strip_0x():
    obj = LiveObject(address="0xabc", topics=["0xsig", "0xsession1"], data="0xbeef")
    values = scenario_values([obj])
    assert values["topic0"] == "0xsig"
    assert values["topic1"] == "0xsession1"[2:]  # spliced into call data, no 0x
    assert values["data"] == "beef"
    assert values["address"] == "0xabc"
    with pytest.raises(ValueError):
        scenario_values([obj], index=5)
    with pytest.raises(ValueError):
        scenario_values([])


def test_fill_scenario_substitutes_and_leaves_unknown_loud():
    scenario = {"calls": [{"target": "0xabc", "data": "0x8913dcaa{{topic1}}{{data}}"}]}
    filled = fill_scenario(scenario, {"topic1": "aa", "data": "bb"})
    assert filled["calls"][0]["data"] == "0x8913dcaaaabb"
    # An unfilled placeholder stays, so the scenario fails loudly, never silently.
    assert "{{missing}}" in fill_scenario({"x": "{{missing}}"}, {})["x"]
