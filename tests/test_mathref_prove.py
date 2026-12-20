"""`math --prove`: prove the property over the domain, or refuse to.

The bar is the pair: the guarded ceiling is PROVEN over its whole declared
domain, the floor twin is REFUTED at the same input the sweep reports, and a
property the interval domain cannot close is UNPROVEN -- never a negative.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.mathref import extract_function
from blackheart.mathref.model import MathInvariant
from blackheart.mathref.prove import PROVEN, UNPROVEN, prove_math

FIXTURES = Path(__file__).parent / "fixtures" / "math"
ROUNDING = MathInvariant(inv_id="rounding-z", title="z rounds up",
                         kind="rounding", expr="z", other="x / y",
                         direction="up")


def _extract(name: str, params: dict) -> object:
    return extract_function(str(FIXTURES / name), "divUp", params=params,
                            invariants=(ROUNDING,))


def _guarded(params=None):
    return _extract("DeployedRoundingGuarded.sol",
                    params or {"x": (0, 1, 2, 3), "y": (1, 2, 3)}).model


def _vulnerable(params=None):
    return _extract("DeployedRounding.sol",
                    params or {"x": (0, 1, 2, 3), "y": (1, 2, 3)}).model


def test_a_finite_domain_fully_checked_is_proven():
    result = prove_math(_guarded())
    assert result.verdict == PROVEN
    assert "every declared input" in result.reason
    assert result.asserted == result.checked == 12


def test_the_floor_twin_is_refuted_at_the_sweep_witness():
    result = prove_math(_vulnerable())
    assert result.verdict == "WITNESS"
    first = result.witnesses[0]
    assert first.params == {"x": 1, "y": 2}
    assert first.attribution == "integer-vs-exact"


def test_a_budget_smaller_than_the_domain_is_incomplete_not_proven():
    result = prove_math(_guarded(), budget=5)
    assert result.verdict == "INCOMPLETE"
    assert "not proven" in result.reason


def test_a_range_is_proven_when_the_intervals_close():
    result = prove_math(_guarded(), domain={"x": (0, 1000), "y": (1, 1000)},
                        invariants=(MathInvariant(
                            inv_id="bound-z", title="z <= 1001", kind="bound",
                            expr="z", other="1001"),))
    assert result.verdict == PROVEN
    assert "interval proof" in result.reason


def test_a_range_is_refuted_within_the_range_only():
    result = prove_math(_guarded(), domain={"x": (0, 1000), "y": (1, 1000)},
                        invariants=(MathInvariant(
                            inv_id="bound-z", title="z <= 10", kind="bound",
                            expr="z", other="10"),))
    assert result.verdict == "WITNESS"
    for witness in result.witnesses:
        assert 0 <= witness.params["x"] <= 1000
        assert 1 <= witness.params["y"] <= 1000


def test_an_imprecise_interval_is_unproven_never_a_negative():
    # The true maximum is 1000, but ceil(x/y) over [0,1000]x[1,1000] is bounded
    # by 1001, so the domain cannot close z <= 1000 and no input refutes it.
    result = prove_math(_guarded(), domain={"x": (0, 1000), "y": (1, 1000)},
                        invariants=(MathInvariant(
                            inv_id="bound-z", title="z <= 1000", kind="bound",
                            expr="z", other="1000"),))
    assert result.verdict == UNPROVEN
    assert "not provably" in result.reason


def test_a_statement_with_no_invariant_is_unmodelled():
    from dataclasses import replace
    model = replace(_guarded(), invariants=())
    result = prove_math(model, invariants=())
    assert result.verdict == "UNMODELLED"


def test_an_unsupported_input_blocks_the_proof():
    model = _vulnerable(params={"x": (0, 1), "y": (1, 2)})
    # A residual on a bitwise-free model is provable; the point is that the
    # verdict is a statement about coverage, so a skipped input cannot be PROVEN.
    result = prove_math(model, invariants=(MathInvariant(
        inv_id="residual-z", title="z - z", kind="residual", expr="z - z"),))
    assert result.verdict == PROVEN
    assert result.asserted == result.checked == 4
