"""The symbolic NOT is exact when concrete and unbounded when symbolic."""

from blackheart.symbolic.expr import Const, Var, bnot, eval_expr
from blackheart.symbolic.solver import _vars, interval


def test_concrete_not_is_exact():
    assert eval_expr(bnot(Const(0)), {}) == 2**256 - 1
    assert eval_expr(bnot(Const(2**256 - 1)), {}) == 0
    assert interval(bnot(Const(0)), {}) == (2**256 - 1, 2**256 - 1)


def test_symbolic_not_is_unbounded_and_keeps_its_variable():
    assert interval(bnot(Var("x")), {"x": (0, 255)}) == (
        -float("inf"), float("inf"))
    assert _vars(bnot(Var("x"))) == {Var("x")}
