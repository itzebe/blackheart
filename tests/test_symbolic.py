"""The symbolic layer must solve what it can and say UNKNOWN when it cannot.

These tests pin the three-valued contract: SAT only with a verified witness, UNSAT
only when interval propagation empties a domain, UNKNOWN otherwise. They also pin
that the executor finds a numeric-window violation symbolically and clears the
guarded twin.
"""

from __future__ import annotations

from blackheart.ingest.synthesize import OpModel, _Effect
from blackheart.symbolic import (
    Bin,
    Const,
    SymOp,
    Var,
    eq,
    execute,
    from_op_models,
    gt,
    implies,
    le,
    lt,
    solve,
)


def test_solver_finds_a_value_inside_a_window():
    result = solve([gt(Var("x"), 750), le(Var("x"), 800)], {"x": (0, 1000)})
    assert result.status == "SAT"
    assert 750 < result.assignment["x"] <= 800


def test_solver_proves_an_empty_interval_unsat():
    result = solve([gt(Var("x"), 1000), lt(Var("x"), 0)], {"x": (0, 1000)})
    assert result.status == "UNSAT"


def test_solver_returns_unknown_for_a_non_linear_unsatisfiable_claim():
    result = solve([eq(Bin("*", Var("x"), Var("x")), Const(3))], {"x": (0, 100)})
    assert result.status == "UNKNOWN"


def test_solver_finds_a_non_linear_witness_by_enumeration():
    result = solve([eq(Bin("*", Var("x"), Var("x")), Const(4))], {"x": (0, 100)})
    assert result.status == "SAT"
    assert result.assignment["x"] == 2


def _borrow_op():
    return OpModel(
        name="borrow",
        params=("amount",),
        guards=(("bin", "<=",
                 ("bin", "+", ("id", "debt"), ("id", "amount")), ("num", 800)),),
        effects=(_Effect("add", "debt", None, ("id", "amount")),),
    )


def test_from_op_models_converts_the_ingest_ir():
    ops, unsupported = from_op_models([_borrow_op()])
    assert unsupported == []
    assert ops[0].name == "borrow"
    assert ops[0].effects[0][0] == "add"


def _vulnerable_ops():
    return [
        from_op_models([_borrow_op()])[0][0],
        # liquidate fires at the borrow LTV (750) instead of the threshold (800)
        SymOp(name="liquidate", guards=(gt(Var("debt"), 750),),
              effects=(("add", "seized", Const(100)),)),
    ]


def _patched_ops():
    return [
        from_op_models([_borrow_op()])[0][0],
        SymOp(name="liquidate", guards=(gt(Var("debt"), 800),),
              effects=(("add", "seized", Const(100)),)),
    ]


INVARIANT = implies(gt(Var("seized"), 0), gt(Var("debt"), 800))


def test_executor_finds_the_numeric_window_symbolically():
    result = execute(_vulnerable_ops(), invariant=INVARIANT,
                     domains={"amount": (0, 1000)}, max_depth=2)
    assert result.violations, "the symbolic executor must reach the window"
    witness = result.violations[0].assignment
    assert 750 < witness.get("amount", 0) <= 800


def test_executor_clears_the_guarded_twin():
    result = execute(_patched_ops(), invariant=INVARIANT,
                     domains={"amount": (0, 1000)}, max_depth=2)
    assert result.violations == []
    assert result.exhausted
