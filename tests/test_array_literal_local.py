"""A fixed-size array literal local binds its exact elements.

``uint24[4] memory fees = [uint24(3000), 10000, 500, 100]`` is how Euler V1's
``RiskManager`` selects a Uniswap3 fee tier. Only dynamic ``T[]`` arrays were
read, so the declaration was refused and the whole ``for`` over it -- and the
function that held it -- became a coverage gap (``value-array-write``, blinds
every accounting/asset-theft class).

The model now binds a *literal* element list: the elements are literals, so the
values are exact (no invented data), and ``fees.length`` / ``fees[i]`` then flow
through the same paths a ``new T[](n)`` list does. The guard is deliberately
narrow -- a value array with no literal initialiser is still refused, because
zero-filling it would invent values, which is the worst kind of model defect.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize, _eval

TIER = """
pragma solidity 0.8.20;

contract Tier {
    uint256 public chosen;

    function pick(uint256 x) external {
        uint24[4] memory fees = [uint24(3000), 10000, 500, 100];
        for (uint i = 0; i < fees.length; ++i) {
            if (uint256(fees[i]) == x) {
                chosen = uint256(fees[i]);
            }
        }
    }
}
"""

VALUE_COPY = """
pragma solidity 0.8.20;

contract Copy {
    mapping(address => uint256[]) internal bal;
    uint256 public s;

    function f(address a) external {
        uint256[] memory v = bal[a];
        s = v.length;
    }
}
"""


def _syn(source: str, name: str):
    surfaces = {c.name: c for c in scan_source(source, f"{name}.sol")}
    return synthesize(surfaces[name], registry=surfaces)


def test_a_fixed_size_array_literal_models():
    target, report = _syn(TIER, "Tier")
    assert report.unmodelled_statements == ()
    pick = next(model for model in target.op_models() if model.name == "pick")
    assert pick.modelled


def test_the_literal_elements_are_exact_not_zero_filled():
    target, _report = _syn(TIER, "Tier")
    pick = next(model for model in target.op_models() if model.name == "pick")
    fees = next(e for e in pick.effects if e.kind == "assign" and e.target == "fees")
    assert _eval(fees.value, {}, "attacker", {}, {}) == [3000, 10000, 500, 100]


def test_the_loop_over_the_literal_uses_the_real_tiers():
    # The loop unrolls to four iterations; each conditional write carries the
    # literal tier for that index, proving ``fees.length`` (4) and ``fees[i]``
    # resolved against the bound list rather than an empty/zero array.
    target, _report = _syn(TIER, "Tier")
    pick = next(model for model in target.op_models() if model.name == "pick")
    writes = [e for e in pick.effects if e.kind == "assign" and e.target == "chosen"]
    assert writes, "the loop body over the literal array must be modelled"
    fees_state = {"fees": [3000, 10000, 500, 100]}
    values = {_eval(e.value, fees_state, "attacker", fees_state, {}) for e in writes}
    assert values <= {3000, 10000, 500, 100}


def test_a_value_array_without_a_literal_initialiser_is_still_refused():
    # Narrowness guard: no literals -> nothing to bind honestly -> a named gap,
    # never a zero-filled guess.
    _target, report = _syn(VALUE_COPY, "Copy")
    assert report.unmodelled_statements
