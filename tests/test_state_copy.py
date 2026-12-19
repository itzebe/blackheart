"""The fast state copier must be a copy, not a shared reference."""
from __future__ import annotations

from blackheart.state_copy import clone_state


def test_a_clone_is_equal_and_independent():
    state = {"a": {"b": [1, 2, {"c": 3}]}, "n": None, "f": 1.5, "s": "x"}
    clone = clone_state(state)
    assert clone == state
    clone["a"]["b"][2]["c"] = 99
    clone["a"]["b"].append(4)
    assert state["a"]["b"][2]["c"] == 3
    assert state["a"]["b"] == [1, 2, {"c": 3}]


def test_a_tuple_holding_a_list_is_still_copied():
    state = {"t": (1, [2]), "s": {3}}
    clone = clone_state(state)
    clone["t"][1].append(4)
    clone["s"].add(5)
    assert state["t"][1] == [2]
    assert state["s"] == {3}


def test_a_value_the_copier_does_not_know_is_deep_copied():
    class Box:
        def __init__(self) -> None:
            self.values = [1]

    box = Box()
    clone = clone_state({"box": box})
    assert clone["box"] is not box
    clone["box"].values.append(2)
    assert box.values == [1]
