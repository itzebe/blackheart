"""Acceptance bar for a struct-array element the model grows and then writes.

``proposals[id].splitData.length++`` appends a zero-initialised element, and the
DAO's ``splitDAO`` then reads and writes ``p.splitData[0].newDAO``. The model
held the array as ``{"length": 1}`` with no element, so the *read* refused the
whole operation: ``splitDAO`` modelled 27 of 27 statements and reverted at the
first one that touched the split's data.

Two rules are pinned here, and both are Solidity's, not the model's:

* an element of an array that carries a length and was never written is a
  zeroed struct, so a field of it reads 0 (an index at or past the length stays
  Solidity's out-of-bounds revert and is not turned into a zero read);
* one ``if`` is one decision. The parser stamps the block's condition on every
  statement of the body, and re-reading it per statement dropped the rest of a
  block whose own first write falsified its guard -- the DAO wrote
  ``splitData[0].newDAO`` and then skipped ``splitBalance``/``rewardToken``/
  ``totalSupply``, leaving the split's divisor at zero.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source, tree_registry
from blackheart.ingest.synthesize import synthesize

SOURCE = """
pragma solidity 0.8.20;

contract Splitter {
    struct SplitData { address newDAO; uint256 total; uint256 balance; }
    struct Proposal { bool passed; SplitData[] splitData; }

    mapping(uint256 => Proposal) public proposals;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function fund() external payable {
        balances[msg.sender] += msg.value;
        totalSupply += msg.value;
    }

    function propose() external {
        proposals[0].splitData.length++;
    }

    function split(address curator) external {
        if (proposals[0].splitData[0].newDAO == address(0)) {
            proposals[0].splitData[0].newDAO = curator;
            proposals[0].splitData[0].total = totalSupply;
            proposals[0].splitData[0].balance = 7;
            proposals[0].passed = true;
        }
    }
}
"""


def _target():
    registry = tree_registry(scan_source(SOURCE, "Splitter.sol"))
    contract = registry["Splitter"]
    target, report = synthesize(contract, registry=registry)
    return target, report


def test_the_element_read_no_longer_refuses_the_operation() -> None:
    _target_, report = _target()
    assert "split" in report.modelled_ops
    assert not [s for s in report.unmodelled_statements if "splitData" in s]


def test_a_grown_element_is_zeroed_and_accepts_the_whole_block() -> None:
    target, _report = _target()
    state = target.reset()
    assert target.step(state, "fund", "attacker", {"__value__": 100})
    assert target.step(state, "propose", "attacker", {})
    assert target.step(state, "split", "attacker", {"curator": "attacker"})
    element = state["proposals"][0]["splitData"][0]
    assert element["newDAO"] == "attacker"
    # The guard is evaluated once: the writes after the one that falsifies it
    # still land, which is what Solidity does.
    assert element["total"] == 100
    assert element["balance"] == 7
    assert state["proposals"][0]["passed"] == 1  # the model holds a bool as 0/1


def test_a_second_split_is_a_no_op_because_the_guard_is_now_false() -> None:
    target, _report = _target()
    state = target.reset()
    assert target.step(state, "fund", "attacker", {"__value__": 100})
    assert target.step(state, "propose", "attacker", {})
    assert target.step(state, "split", "attacker", {"curator": "attacker"})
    assert target.step(state, "split", "attacker", {"curator": "victim"})
    element = state["proposals"][0]["splitData"][0]
    assert element["newDAO"] == "attacker"
    assert element["balance"] == 7
