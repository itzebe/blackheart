"""A library call in a modifier body is the same call as in a function body.

``modifier updateReward { lastUpdateTime = SafeCast.toUint48(block.timestamp);
accrued += Math.mulDiv(a, b, d, Math.Rounding.Ceil); }`` is how OpenZeppelin-era
rewards contracts keep their accounting. Four defects were one mistake in
different clothes, and each one left the whole operation unmodelled:

* the library normaliser rewrote **function** bodies only, so a qualified call in
  a modifier body stayed ``Lib.f(...)`` and was read as an unknown identifier;
* the merge that makes a helper callable scanned function bodies only, so a
  helper named *only* in a modifier body was never merged;
* an overload is selected by its argument types, so an enum member argument
  (``Math.Rounding.Ceil``) had to be folded to its ordinal first;
* a merged library body spells its own enum bare (``Rounding.Ceil``), which the
  unscoped enum table did not fold.
"""
from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

LIBRARIES = """
library SafeCast {
    function toUint48(uint256 value) internal pure returns (uint48) {
        require(value <= type(uint48).max);
        return uint48(value);
    }
}
library Math {
    enum Rounding { Floor, Ceil }
    function mulDiv(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) {
        return a * b / d;
    }
    function mulDiv(uint256 a, uint256 b, uint256 d, Rounding rounding)
        internal pure returns (uint256)
    {
        uint256 q = a * b / d;
        if (rounding == Rounding.Ceil && (a * b) % d > 0) { q += 1; }
        return q;
    }
}
"""

REWARDS = """
contract Rewards {
    uint48 public lastUpdateTime;
    uint256 public accrued;
    uint256 public rate;
    modifier updateReward(uint256 amount) {
        lastUpdateTime = SafeCast.toUint48(block.timestamp);
        accrued += Math.mulDiv(amount, rate, 1e18, Math.Rounding.Ceil);
        _;
    }
    function credit(uint256 amount) external updateReward(amount) {
        rate = amount;
    }
}
"""


def _model():
    contract = next(s for s in scan_source(REWARDS, "Rewards.sol")
                    if s.name == "Rewards")
    libraries = {s.name: s for s in scan_source(LIBRARIES, "Libs.sol")}
    target, report = synthesize(contract, constants=libraries)
    credit = next(op for op in target.op_models() if op.name == "credit")
    return target, report, credit


def test_a_library_call_in_a_modifier_body_is_modelled_and_runs():
    target, report, credit = _model()

    assert report.unmodelled_statements == (), report.unmodelled_statements
    assert credit.modelled is True, credit.unmodelled
    written = ({effect.target for effect in credit.effects}
               | {call.assign_to for call in credit.calls if call.assign_to})
    assert {"lastUpdateTime", "accrued", "rate"} <= written

    # The model runs the modifier, so the library assignment is a write, not a
    # no-op that reads clean.
    state = target.reset()
    assert target.apply_ordered(state, credit, "attacker", {"amount": 7})
    assert state["lastUpdateTime"] == 1        # block.timestamp is 1 in the model
    assert state["rate"] == 7


def test_the_overloaded_library_call_selects_the_rounding_overload():
    target, _report, credit = _model()
    library = {s.name: s for s in scan_source(LIBRARIES, "Libs.sol")}["Math"]
    assert len([f for f in library.functions if f.name == "mulDiv"]) == 2

    # The rounding overload increments on a remainder: one wei of rate over a
    # WAD must round up to 1, where the floor overload would leave 0.
    state = target.reset()
    state["rate"] = 10 ** 18
    assert target.apply_ordered(state, credit, "attacker", {"amount": 1})
    assert state["accrued"] == 1
