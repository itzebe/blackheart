"""Acceptance bar: a struct literal is an argument, and an overload can be typed by it.

The Compound family -- CToken, CErc20, CEther, and every fork of them, which is
most lending markets ever deployed -- computes interest with one statement::

    Exp memory simpleInterestFactor = mul_(Exp({mantissa: borrowRateMantissa}), blockDelta);

The expression parser could not tokenise ``{``, so that *one* statement was
unmodelled; ``accrueInterest`` is called by every ``*Internal`` helper, so the
whole contract fell to eight unmodelled helpers and every external operation
with them -- 81 of 116 unmodelled statements on the real Compound tree and 65 of
88 on Cream.

A struct literal is two things the model already had, joined: a value (the
struct local branch builds one from ``Foo({a: 1})``) and a call argument. The
overload selector already narrows by argument type, but a literal has no type
it can read, so ``mul_(Exp memory, uint256)`` and ``mul_(uint256, uint256)``
were both plausible and the name stayed a gap.

These tests pin the join and the typing. A miss here is a miss on real code; a
wrong overload body would be worse than the gap, so the value is asserted, not
just the fact that something was modelled.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

COMPOUND_SHAPE = """
pragma solidity 0.8.20;

library ExponentialNoError {
    uint256 internal constant expScale = 1e18;
    struct Exp { uint256 mantissa; }

    function mul_(Exp memory a, uint256 b) internal pure returns (Exp memory) {
        return Exp({mantissa: mul_(a.mantissa, b)});
    }
    function mul_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a * b / expScale;
    }
    function truncate(Exp memory exp) internal pure returns (uint256) {
        return exp.mantissa / expScale;
    }
}

contract Market {
    using ExponentialNoError for Exp;

    uint256 public borrowRateMantissa = 2e18;
    uint256 public totalBorrows;
    uint256 public lastAccruedBlock;

    function accrueInterest(uint256 blockDelta) external {
        Exp memory simpleInterestFactor = mul_(Exp({mantissa: borrowRateMantissa}), blockDelta);
        uint256 interestAccumulated = truncate(simpleInterestFactor);
        totalBorrows += interestAccumulated;
        lastAccruedBlock = blockDelta;
    }
}
"""


def _contracts(src: str):
    return scan_source(src, "Market.sol")


def test_a_struct_literal_argument_is_modelled_and_the_interest_is_exact():
    """``mul_(Exp({mantissa: r}), d)`` is ``r * d / 1e18``, the Exp overload."""
    surfaces = {c.name: c for c in _contracts(COMPOUND_SHAPE)}
    target, report = synthesize(surfaces["Market"], registry=surfaces)
    assert "accrueInterest" in report.modelled_ops, report.unmodelled_statements

    state = target.reset()
    assert target.step(state, "accrueInterest", "attacker",
                       {"blockDelta": 10**18})
    # 2e18 * 1e18 / 1e18 = 2e18, truncated by 1e18 = 2.
    assert state["totalBorrows"] == 2
    assert state["lastAccruedBlock"] == 10**18


def test_the_scalar_overload_is_still_selected_for_a_scalar_argument():
    """Typing must not swing the other way: a uint argument picks ``mul_(uint,uint)``."""
    src = COMPOUND_SHAPE.replace(
        "uint256 interestAccumulated = truncate(simpleInterestFactor);",
        "uint256 interestAccumulated = mul_(borrowRateMantissa, blockDelta);")
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["Market"], registry=surfaces)
    assert "accrueInterest" in report.modelled_ops, report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "accrueInterest", "attacker",
                       {"blockDelta": 10**18})
    assert state["totalBorrows"] == 2 * 10**18  # 2e18 * 1e18 / 1e18, untruncated


def test_a_member_read_of_a_struct_parameter_types_the_inner_call():
    """``mul_(a.mantissa, b)`` inside the library: ``a.mantissa`` is a uint256.

    Without the field's declared type the inner call could not be typed, so the
    library body itself stayed unmodelled and the outer call had nothing to
    inline.
    """
    surfaces = {c.name: c for c in _contracts(COMPOUND_SHAPE)}
    target, _report = synthesize(surfaces["Market"], registry=surfaces)
    helpers = getattr(target, "_helpers", {}) or {}
    assert helpers, "the library helpers must be merged"
    assert all(model.modelled for model in helpers.values()), {
        name: model.unmodelled for name, model in helpers.items()
        if not model.modelled}


def test_an_untypeable_struct_literal_stays_a_gap():
    """A literal whose type the tree does not declare is not guessed into a call."""
    src = COMPOUND_SHAPE.replace("struct Exp { uint256 mantissa; }",
                                 "struct Exp { uint256 mantissa; }")
    src = src.replace("Exp memory simpleInterestFactor = mul_(Exp({mantissa: borrowRateMantissa}), blockDelta);",
                      "Exp memory simpleInterestFactor = mul_(Unknown({mantissa: borrowRateMantissa}), blockDelta);")
    surfaces = {c.name: c for c in _contracts(src)}
    _target, report = synthesize(surfaces["Market"], registry=surfaces)
    assert "accrueInterest" not in report.modelled_ops
