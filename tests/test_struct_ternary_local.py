"""Acceptance bar: a struct value chosen at run time is a value, not a gap.

Compound and every fork of it index rewards through one statement::

    Double memory ratio = supplyTokens > 0 ? fraction(accrued, supplyTokens)
                                          : Double({mantissa: 0});

The value parser folds a ternary of scalars but not of structs, so the statement
was unmodelled -- and because it sits inside ``updateCompSupplyIndex``, that
helper was unmodelled, and every operation that calls the helper went with it.
On the real Compound 2021 tree that was 9 of 44 ``Comptroller`` operations and 30
of 98 unmodelled statements.

Two rules keep the fork honest:

* each branch is built by the rule the struct-local branch already uses, so a
  branch the model cannot read (a call to a name the tree does not resolve)
  leaves the whole statement a gap rather than half a value;
* the two branches are guarded by ``c`` and ``!c`` under the statement's own
  condition, so the model explores both and never assumes one.

The second test pins the declaration scan. ``_call_site_types`` consumed the
``;`` that ended a declaration, so in a run of them every second name was lost
(``uint seizeTokens; Exp memory numerator; Exp memory denominator;`` lost
``numerator``), the overload could not be selected, and the liquidation price
computation stayed unmodelled for want of a local's type.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

COMPOUND_SHAPE = """
pragma solidity 0.8.20;

contract Comptroller {
    struct Double { uint256 mantissa; }
    uint256 internal constant doubleScale = 1e18;

    mapping(address => uint256) public compAccrued;
    mapping(address => uint256) public compSupplyState;

    function div_(uint256 a, uint256 b) internal pure returns (uint256) {
        require(b > 0);
        return a / b;
    }

    function fraction(uint256 a, uint256 b) internal pure returns (Double memory) {
        return Double({mantissa: div_(a * doubleScale, b)});
    }

    function updateCompSupplyIndex(address cToken, uint256 supplySpeed,
                                   uint256 supplyTokens) internal {
        uint256 accrued = supplySpeed * 10;
        Double memory ratio = supplyTokens > 0
            ? fraction(accrued, supplyTokens)
            : Double({mantissa: 0});
        compSupplyState[cToken] = compSupplyState[cToken] + ratio.mantissa;
    }

    function claimComp(address cToken, uint256 supplySpeed,
                       uint256 supplyTokens) external {
        updateCompSupplyIndex(cToken, supplySpeed, supplyTokens);
        compAccrued[msg.sender] = compAccrued[msg.sender] + 1;
    }
}
"""


def _contracts(src: str):
    return scan_source(src, "Comptroller.sol")


def test_a_struct_ternary_is_modelled_and_the_helper_caller_with_it():
    """The ternary models, so the helper models, so its caller models."""
    surfaces = {c.name: c for c in _contracts(COMPOUND_SHAPE)}
    target, report = synthesize(surfaces["Comptroller"], registry=surfaces)
    assert "claimComp" in report.modelled_ops, report.unmodelled_statements

    # supplyTokens > 0: ratio = 10 * supplySpeed * 1e18 / supplyTokens.
    state = target.reset()
    assert target.step(state, "claimComp", "attacker",
                       {"cToken": 1, "supplySpeed": 2, "supplyTokens": 4})
    assert state["compSupplyState"] == {1: 5 * 10**18}
    assert state["compAccrued"] == {"attacker": 1}

    # supplyTokens == 0 takes the other branch: ratio is the zero struct.
    state = target.reset()
    assert target.step(state, "claimComp", "attacker",
                       {"cToken": 1, "supplySpeed": 2, "supplyTokens": 0})
    assert state["compSupplyState"] == {1: 0}
    assert state["compAccrued"] == {"attacker": 1}


def test_a_branch_the_model_cannot_read_keeps_the_whole_statement_a_gap():
    """A branch that names an unresolved function is not half-modelled."""
    src = COMPOUND_SHAPE.replace("? fraction(accrued, supplyTokens)",
                                 "? unknownHelper(accrued, supplyTokens)")
    surfaces = {c.name: c for c in _contracts(src)}
    _target, report = synthesize(surfaces["Comptroller"], registry=surfaces)
    assert "claimComp" not in report.modelled_ops
    # The helper is what went unmodelled, so the caller reports the call that
    # named it -- never a half-built struct value.
    assert any("updateCompSupplyIndex" in statement
               for statement in report.unmodelled_statements)


def test_a_run_of_local_declarations_types_every_name():
    """``uint a; Exp b; Exp c;`` must not lose ``b`` to the consumed ``;``."""
    src = """
pragma solidity 0.8.20;

contract Liquidation {
    struct Exp { uint256 mantissa; }
    uint256 internal constant expScale = 1e18;
    uint256 public seized;

    function mul_(Exp memory a, Exp memory b) internal pure returns (Exp memory) {
        return Exp({mantissa: a.mantissa * b.mantissa / expScale});
    }
    function mul_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a * b;
    }
    function div_(Exp memory a, Exp memory b) internal pure returns (Exp memory) {
        return Exp({mantissa: a.mantissa * expScale / b.mantissa});
    }
    function div_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a / b;
    }
    function truncate(Exp memory e) internal pure returns (uint256) {
        return e.mantissa / expScale;
    }

    function seizePrice(uint256 incentive, uint256 priceBorrowed,
                        uint256 priceCollateral) external {
        uint256 rate = 2 * expScale;
        Exp memory numerator;
        Exp memory denominator;
        Exp memory ratio;

        numerator = mul_(Exp({mantissa: incentive}), Exp({mantissa: priceBorrowed}));
        denominator = mul_(Exp({mantissa: priceCollateral}), Exp({mantissa: rate}));
        ratio = div_(numerator, denominator);
        seized = truncate(ratio);
    }
}
"""
    surfaces = {c.name: c for c in scan_source(src, "Liquidation.sol")}
    target, report = synthesize(surfaces["Liquidation"], registry=surfaces)
    assert "seizePrice" in report.modelled_ops, report.unmodelled_statements

    state = target.reset()
    assert target.step(state, "seizePrice", "attacker",
                       {"incentive": 10**18, "priceBorrowed": 2 * 10**18,
                        "priceCollateral": 10**18})
    # (1e18 * 2e18 / 1e18) / (1e18 * 2e18 / 1e18) = 1e18, truncated = 1.
    assert state["seized"] == 1
