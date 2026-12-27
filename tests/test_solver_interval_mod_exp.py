"""Sound interval tightening for modulo and exponentiation.

The declarative solver's ``interval()`` bounded ``+ - * /`` but left ``%`` and
``**`` unbounded, so any dependent range was over-approximated to
``(-inf, inf)``. The concrete consumer is the symbolic EVM's key/offset
enumeration (``_key_values``): a symbolic key such as ``j % 8`` used to halt as
``unsupported`` and now enumerates ``[0, 7]`` -- each its own branch, none
guessed. These tests pin the *sound* cases only: a tightening can shrink a range,
so it must never round or invent a value, and every non-exact case must stay
unbounded.
"""

from __future__ import annotations

from blackheart.symbolic.expr import Bin, Const, Var
from blackheart.symbolic.solver import INF, interval, solve


def test_modulo_by_concrete_positive_divisor_is_bounded():
    expr = Bin("%", Var("x"), Const(10))
    assert interval(expr, {"x": (0.0, 95.0)}) == (0.0, 9.0)


def test_modulo_unit_divisor_is_zero():
    expr = Bin("%", Var("x"), Const(1))
    assert interval(expr, {"x": (0.0, 95.0)}) == (0.0, 0.0)


def test_modulo_with_symbolic_divisor_stays_unbounded():
    expr = Bin("%", Var("x"), Var("k"))
    assert interval(expr, {"x": (0.0, 100.0), "k": (1.0, 10.0)}) == (-INF, INF)


def test_modulo_with_negative_dividend_stays_unbounded():
    expr = Bin("%", Var("x"), Const(10))
    assert interval(expr, {"x": (-5.0, 5.0)}) == (-INF, INF)


def test_power_with_small_constant_exponent_is_bounded():
    expr = Bin("**", Var("x"), Const(2))
    assert interval(expr, {"x": (0.0, 3.0)}) == (0.0, 9.0)


def test_power_with_symbolic_exponent_stays_unbounded():
    expr = Bin("**", Var("x"), Var("n"))
    assert interval(expr, {"x": (1.0, 3.0), "n": (1.0, 2.0)}) == (-INF, INF)


def test_power_with_negative_base_stays_unbounded():
    expr = Bin("**", Var("x"), Const(2))
    assert interval(expr, {"x": (-3.0, 3.0)}) == (-INF, INF)


def test_power_result_too_large_for_exact_float_stays_unbounded():
    # 2**60 == 1.15e18 > 2**53, so the bound is not exact -> unbounded.
    expr = Bin("**", Var("x"), Const(4))
    assert interval(expr, {"x": (0.0, 1.0e6)}) == (-INF, INF)


def test_the_tightened_bounds_do_not_change_a_satisfiable_query():
    # Tightening interval() alone must never make a satisfiable modulo query
    # UNSAT (the solver enumerates the witness regardless of the bound).
    expr = Bin("==", Bin("%", Var("x"), Const(10)), Const(3))
    result = solve([expr], {"x": (0, 1_000_000_000)})
    assert result.status == "SAT"
    assert result.assignment["x"] % 10 == 3


def test_symbolic_evm_enumerates_a_modulo_bounded_offset():
    # The real consumer: a symbolic offset ``j % 8`` over ``j in [0, 100]`` now
    # enumerates its eight concrete values instead of halting as unsupported.
    from blackheart.symbolic.evm import _key_values

    values = _key_values(Bin("%", Var("j"), Const(8)), {"j": (0, 100)},
                         step=1, cap=64)
    assert values == [0, 1, 2, 3, 4, 5, 6, 7]


def test_symbolic_evm_still_halts_on_a_symbolic_divisor():
    # A symbolic divisor is not bounded, so enumeration must stay unsupported.
    from blackheart.symbolic.evm import _key_values

    assert _key_values(Bin("%", Var("j"), Var("k")),
                       {"j": (0, 100), "k": (1, 10)}, step=1, cap=64) is None
