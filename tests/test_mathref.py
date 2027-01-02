"""The exact-rational differential: a numerics-defined invariant is testable.

The class is the one no state machine can express. A solver that must land on
its curve, a conversion that must not return more than it took -- the defect is
in the arithmetic, not in the sequence of operations. Every test here pins one
half of the claim: the vulnerable model *breaks* the declared property, and the
guarded twin, differing in one method, stays clean with zero integer-vs-exact
error.
"""

from __future__ import annotations

from fractions import Fraction
from pathlib import Path

import pytest

from blackheart.invariants.math_targets import MATH_MODELS, model_for
from blackheart.mathref import (
    ALGORITHM,
    INCOMPLETE,
    INTEGER_ONLY,
    INTEGER_VS_EXACT,
    NO_WITNESS,
    UNMODELLED,
    WITNESS,
    Assign,
    Branch,
    Iterate,
    MathInvariant,
    MathModel,
    MathParam,
    extract_function,
    run_math,
    with_invariants,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "math"


# --------------------------------------------------------------------------- #
# The engine on the registered pairs
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("name", ["math-iteration", "math-rounding"])
def test_the_vulnerable_model_breaks_its_declared_property(name):
    result = run_math(model_for(name))
    assert result.verdict == WITNESS
    assert result.witnesses
    first = result.witnesses[0]
    assert first.params, "a witness must name the input that produced it"


@pytest.mark.parametrize("name", ["math-iteration-guarded", "math-rounding-guarded"])
def test_the_guarded_twin_is_clean(name):
    result = run_math(model_for(name))
    assert result.verdict == NO_WITNESS, result.verdict_line()
    if name == "math-rounding-guarded":
        assert result.max_relative_error == 0, "a closed-form twin must not drift"
    else:
        # A data-dependent loop has no exact fixed point: the exact reference
        # stops at sixteen steps, so the twin is checked on the integer side and
        # the result says so instead of claiming an exact match.
        assert result.unsupported >= 1
        assert "not a safe target" in result.verdict_line()


def test_the_rounding_defect_is_attributed_to_integer_vs_exact():
    """The exact round trip returns the input; the integer one returns more."""
    result = run_math(model_for("math-rounding"))
    witness = result.witnesses[0]
    assert witness.attribution == INTEGER_VS_EXACT
    assert witness.int_value > witness.exact_value
    assert witness.params["assets"] == 1


def test_the_under_iterated_solver_is_attributed_to_the_algorithm():
    """Four Newton steps are wrong in exact arithmetic too -- it is the algorithm."""
    result = run_math(model_for("math-iteration"))
    witness = result.witnesses[0]
    assert witness.attribution == ALGORITHM
    assert witness.params["a"] == 1000
    assert witness.int_value == 67


def test_a_bounded_sweep_never_reads_as_safe():
    result = run_math(model_for("math-iteration-guarded"))
    assert "not a safe target" in result.verdict_line()


def test_an_undeclared_invariant_is_blocked_not_clean():
    model = MathModel(name="x", params=(MathParam("a", (1,)),), constants={},
                      steps=(), result="a", invariants=())
    result = run_math(model)
    assert result.verdict == "BLOCKED"
    assert "no invariant" in result.reason


def test_a_budget_that_stops_the_sweep_is_incomplete():
    model = MathModel(
        name="wide", params=(MathParam("a", tuple(range(50))),), constants={},
        steps=(Assign("y", "a"),), result="y",
        invariants=(MathInvariant("never", "y <= y", "bound", "y", "y"),))
    result = run_math(model, budget=10)
    assert result.verdict == INCOMPLETE
    assert result.checked == 10


def test_an_exact_reference_that_cannot_run_still_asserts_the_property():
    """A bitwise model has no rational reference; the integer run is still checked."""
    model = MathModel(
        name="bits", params=(MathParam("a", (3,)),), constants={},
        steps=(Assign("y", "a & 1"),), result="y",
        invariants=(MathInvariant("odd", "y <= 0", "bound", "y", "0"),))
    result = run_math(model)
    assert result.verdict == WITNESS
    assert result.witnesses[0].attribution == INTEGER_ONLY


# --------------------------------------------------------------------------- #
# Derived from real-shaped Solidity
# --------------------------------------------------------------------------- #

def _invariants(prefix: str, upper: bool = False):
    invs = [MathInvariant("sqrt-lower", "y*y <= a", "bound",
                          f"{prefix} * {prefix}", "a")]
    if upper:
        invs.append(MathInvariant("sqrt-upper", "a <= (y+1)^2", "bound", "a",
                                  f"({prefix} + 1) * ({prefix} + 1)"))
    return tuple(invs)


def test_the_solver_fixture_is_read_and_breaks():
    extracted = extract_function(
        str(FIXTURES / "NewtonSolver.sol"), "solve",
        params={"a": (1, 2, 3, 7, 16, 100, 1000, 10 ** 6)},
        invariants=_invariants("y"))
    assert extracted.ok, extracted.reason
    result = run_math(extracted.model)
    assert result.verdict == WITNESS
    assert result.witnesses[0].params["a"] == 1000


def test_the_guarded_solver_fixture_is_read_and_clean():
    extracted = extract_function(
        str(FIXTURES / "NewtonSolverGuarded.sol"), "solve",
        params={"a": (1, 2, 3, 7, 16, 100, 1000, 10 ** 6)},
        invariants=_invariants("previous", upper=True))
    assert extracted.ok, extracted.reason
    result = run_math(extracted.model)
    assert result.verdict == NO_WITNESS, result.verdict_line()
    assert result.max_relative_error == 0


def test_the_rounding_fixture_resolves_its_ceiling_helper():
    extracted = extract_function(
        str(FIXTURES / "RoundingVault.sol"), "roundTrip",
        params={"assets": (1, 2, 3, 7, 16, 100, 1000, 10 ** 6)},
        invariants=(MathInvariant("no-gain", "out <= assets", "no-gain",
                                  "out", "assets"),))
    assert extracted.ok, extracted.reason
    # The helper is normalised to the mathematical ceiling, not the biased form.
    assert "divRoundingUp" in extracted.model.helpers["ceilDiv"].body
    result = run_math(extracted.model)
    assert result.verdict == WITNESS
    assert result.witnesses[0].attribution == INTEGER_VS_EXACT
    assert result.witnesses[0].params["assets"] == 1


def test_the_guarded_rounding_fixture_is_clean():
    extracted = extract_function(
        str(FIXTURES / "RoundingVaultGuarded.sol"), "roundTrip",
        params={"assets": (1, 2, 3, 7, 16, 100, 1000, 10 ** 6)},
        invariants=(MathInvariant("no-gain", "out <= assets", "no-gain",
                                  "out", "assets"),))
    assert extracted.ok, extracted.reason
    assert run_math(extracted.model).verdict == NO_WITNESS


def test_a_readable_assembly_assignment_models(tmp_path):
    source = tmp_path / "UnsafeMath.sol"
    source.write_text(
        "pragma solidity ^0.8.0;\n"
        "library UnsafeMath {\n"
        "    function divRoundingUp(uint256 x, uint256 y) internal pure "
        "returns (uint256 z) {\n"
        "        assembly {\n"
        "            z := add(div(x, y), gt(mod(x, y), 0))\n"
        "        }\n"
        "    }\n"
        "}\n", encoding="utf-8")
    extracted = extract_function(str(source), "divRoundingUp",
                                 params={"x": (1, 2, 3), "y": (1, 2)})
    assert extracted.ok, extracted.reason
    assert extracted.model.result == "z"
    ceiling = MathInvariant("rounding-z", "the ceiling", "rounding", "z",
                            other="x / y", direction="up")
    result = run_math(with_invariants(extracted.model, (ceiling,)))
    assert result.verdict == NO_WITNESS, result.verdict_line()


def test_an_unreadable_assembly_construct_is_a_named_gap_with_its_line(tmp_path):
    """A storage write in assembly is a gap: the model has no storage."""
    source = tmp_path / "Memory.sol"
    source.write_text(
        "pragma solidity ^0.8.0;\n"
        "library Memory {\n"
        "    function store(uint256 x) internal pure returns (uint256 z) {\n"
        "        assembly {\n"
        "            sstore(0, x)\n"
        "            z := 1\n"
        "        }\n"
        "    }\n"
        "}\n", encoding="utf-8")
    extracted = extract_function(str(source), "store", params={"x": (1,)})
    assert not extracted.ok
    gap = extracted.gaps[0]
    assert gap.construct == "inline-assembly-statement"
    assert gap.line == 4
    assert str(source) in gap.label()


def test_memory_on_a_constant_slot_models(tmp_path):
    """``mstore(0, x) ... mload(0)`` is a local variable, not a wall."""
    source = tmp_path / "Memory.sol"
    source.write_text(
        "pragma solidity ^0.8.0;\n"
        "library Memory {\n"
        "    function store(uint256 x) internal pure returns (uint256 z) {\n"
        "        assembly {\n"
        "            mstore(0, add(x, 1))\n"
        "            z := mload(0)\n"
        "        }\n"
        "    }\n"
        "}\n", encoding="utf-8")
    extracted = extract_function(
        str(source), "store", params={"x": (0, 1, 2)},
        invariants=(MathInvariant("slot", "z is x + 1", "residual",
                                  "z - x - 1", tol=Fraction(0)),))
    assert extracted.ok, extracted.reason
    result = run_math(extracted.model)
    assert result.verdict == NO_WITNESS, result.verdict_line()
    assert result.asserted == 3


def test_a_guard_assignment_is_hoisted_and_the_guard_holds(tmp_path):
    """``require((z = x + y) >= x)`` is the shape every SafeMath writes."""
    source = tmp_path / "Safe.sol"
    source.write_text(
        "pragma solidity ^0.7.6;\n"
        "library Safe {\n"
        "    function add(uint256 x, uint256 y) internal pure "
        "returns (uint256 z) {\n"
        "        require((z = x + y) >= x);\n"
        "    }\n"
        "}\n", encoding="utf-8")
    extracted = extract_function(
        str(source), "add", contract="Safe",
        params={"x": (1, 2, 2 ** 256 - 1), "y": (1, 2)},
        invariants=(MathInvariant("exact", "z - (x + y)", "residual",
                                  "z - (x + y)", tol=Fraction(0)),),
        wrap=True)
    assert extracted.ok, extracted.reason
    assert extracted.model.result == "z"
    result = run_math(extracted.model)
    # With 0.7 wrapping the overflow input reverts at the guard; no wrapped
    # value is ever returned, which is exactly what the guard is for.
    assert result.verdict == NO_WITNESS
    assert result.reverts >= 1
    assert result.revert_divergences >= 1


def test_a_parameter_with_no_sweep_is_swept_over_a_derived_grid_and_says_so(tmp_path):
    """A declared grid is preferred; an undeclared one is derived and recorded.

    The grid is read from the source (zero, one, the unit, ``uint256`` max and
    every declared constant +/- 1), printed with the result, and still a bounded
    sweep: a miss is "not found in these inputs", never safety.
    """
    source = tmp_path / "One.sol"
    source.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract One { function f(uint256 a) public pure returns (uint256) "
        "{ return a; } }\n", encoding="utf-8")
    extracted = extract_function(str(source), "f", params={})
    assert extracted.ok, extracted.reason
    assert extracted.derived_params == ("a",)
    assert "derived grid for a" in extracted.model.provenance
    assert 2 ** 256 - 1 in extracted.model.params[0].values


def test_an_unreadable_parameter_is_still_unnmodelled(tmp_path):
    source = tmp_path / "Bad.sol"
    source.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Bad { function f(uint256) public pure returns (uint256) "
        "{ return 1; } }\n", encoding="utf-8")
    extracted = extract_function(str(source), "f", params={})
    assert not extracted.ok
    assert "unreadable parameter" in extracted.reason


# --------------------------------------------------------------------------- #
# The CLI, the registry and the coverage ledger
# --------------------------------------------------------------------------- #

def test_the_cli_lists_and_runs_a_model(capsys):
    from blackheart.cli import main

    assert main(["math", "models"]) == 0
    assert "math-rounding" in capsys.readouterr().out
    assert main(["math", "run", "--model", "math-rounding"]) == 0
    assert "WITNESS" in capsys.readouterr().out
    assert main(["math", "run", "--model", "math-rounding-guarded"]) == 0
    assert "NO WITNESS" in capsys.readouterr().out
    assert main(["math", "run", "--model", "no-such-model"]) == 2


def test_the_cli_extracts_a_real_source_function(tmp_path, capsys):
    from blackheart.cli import main

    source = tmp_path / "Solver.sol"
    source.write_text(
        (FIXTURES / "NewtonSolver.sol").read_text(encoding="utf-8"),
        encoding="utf-8")
    code = main([
        "math", "source", str(source), "--function", "solve",
        "--param", "a=1,2,3,16,100,1000", "--invariant", "bound:y * y:a"])
    assert code == 0
    assert "WITNESS" in capsys.readouterr().out


def test_both_math_pairs_are_registered_with_a_guarded_twin():
    from blackheart.invariants.registry import TARGET_SPECS

    kinds = {spec.kind for spec in TARGET_SPECS}
    assert {"math-iteration", "math-rounding"} <= kinds
    for kind in ("math-iteration", "math-rounding"):
        members = [s for s in TARGET_SPECS if s.kind == kind]
        assert any(s.guarded for s in members)
        assert any(not s.guarded for s in members)


def test_the_coverage_ledger_counts_the_numeric_models():
    from blackheart.invariants.coverage import coverage_report

    row = next(r for r in coverage_report() if r.category == "rounding-precision")
    assert row.coverage.value == "modelled"
    assert "math-rounding" in row.targets and "math-iteration" in row.targets


def test_every_registered_math_model_runs():
    for name in MATH_MODELS:
        result = run_math(model_for(name))
        assert result.verdict in (WITNESS, NO_WITNESS, UNMODELLED), name


# --------------------------------------------------------------------------- #
# Inline assembly: the shape every fixed-point library writes
# --------------------------------------------------------------------------- #

UINT_MAX = (1 << 256) - 1


def _source(name: str, function: str, contract: str, invariant: MathInvariant,
            *, wrap: bool = False, params=None):
    extracted = extract_function(
        str(FIXTURES / name), function, contract=contract,
        params=params or {}, invariants=(invariant,), wrap=wrap)
    assert extracted.ok, extracted.reason
    return extracted


def test_an_assembly_ceiling_models_and_its_floor_twin_is_caught():
    """``z := add(div(x, y), gt(mod(x, y), 0))`` is Uniswap's ``divRoundingUp``."""
    ceiling = MathInvariant("rounding-z", "the result is the ceiling", "rounding",
                            "z", other="x / y", direction="up")
    good = run_math(_source("AssemblyRounding.sol", "divRoundingUp",
                            "AssemblyRounding", ceiling).model)
    assert good.verdict == NO_WITNESS, good.verdict_line()
    assert good.reverts, "division by zero must be counted, not hidden"

    floor = run_math(_source("AssemblyRoundingBroken.sol", "divRoundingUp",
                             "AssemblyRoundingBroken", ceiling).model)
    assert floor.verdict == WITNESS
    witness = floor.witnesses[0]
    assert witness.params == {"x": 1, "y": 2}
    assert witness.int_value == 0 and witness.exact_value == Fraction(1, 2)
    assert witness.attribution == INTEGER_VS_EXACT


def test_the_ceiling_holds_at_uint256_max_where_a_float_reference_would_drift():
    """``int / int`` in Python is a float; at 2**256 the reference must not be."""
    ceiling = MathInvariant("rounding-z", "the result is the ceiling", "rounding",
                            "z", other="x / y", direction="up")
    result = run_math(_source(
        "AssemblyRounding.sol", "divRoundingUp", "AssemblyRounding", ceiling,
        params={"x": (UINT_MAX, 1), "y": (1, 3)}).model)
    assert result.verdict == NO_WITNESS, result.verdict_line()


def test_a_branch_with_a_guard_and_an_assembly_write_models():
    """``if (prod1 == 0) { require(...); assembly {...} return result; }``."""
    exact = MathInvariant("residual-result", "the result is floor(a*b/d)",
                          "residual", "result - mulDiv(a, b, d)", tol=Fraction(0))
    # ``b = 1, 2`` keeps the non-overflow branch reachable, so the guarded twin
    # has inputs that return; the overflow inputs are the ones it refuses.
    params = {"a": (2, UINT_MAX), "b": (1, 2, UINT_MAX), "d": (2, 3)}
    broken = run_math(_source("MulDivBranch.sol", "mulDiv", "MulDivBranch",
                              exact, wrap=True, params=params).model)
    assert broken.verdict == WITNESS, broken.verdict_line()
    witness = broken.witnesses[0]
    assert witness.attribution == INTEGER_ONLY, (
        "the exact run cannot read bit operations; the property is asserted on "
        "the integer run against an independent exact-integer formula")
    assert witness.params["a"] == 2 and witness.params["b"] == UINT_MAX

    guarded = run_math(_source("MulDivBranchGuarded.sol", "mulDiv",
                               "MulDivBranchGuarded", exact, wrap=True,
                               params=params).model)
    assert guarded.verdict == NO_WITNESS, guarded.verdict_line()
    assert guarded.reverts, "the guarded twin refuses the overflow instead"


def test_a_yul_for_loop_is_a_bounded_iteration():
    """The loop is in the model, capped at ``_YUL_LOOP_CAP`` and reported."""
    from blackheart.mathref.source import _YUL_LOOP_CAP

    extracted = extract_function(str(FIXTURES / "AssemblyLoop.sol"), "sumTo",
                                 contract="AssemblyLoop")
    assert extracted.ok, extracted.reason
    loops = [step for step in extracted.model.steps if isinstance(step, Iterate)]
    assert len(loops) == 1
    assert loops[0].max_iter == _YUL_LOOP_CAP
    # The loop computes the triangular number, so the property holds exactly.
    model = with_invariants(extracted.model, (MathInvariant(
        "triangular", "z is n*(n-1)/2", "residual",
        "z - n * (n - 1) / 2", tol=Fraction(0)),))
    result = run_math(model)
    assert result.verdict == NO_WITNESS, result.verdict_line()
    assert result.asserted > 0


def test_a_yul_if_is_a_branch():
    from blackheart.mathref.source import _yul_steps

    steps = _yul_steps("if gt(x, 1) { y := add(y, 1) } z := y", {"x", "y", "z"})
    assert isinstance(steps[0], Branch)
    assert steps[0].cond == "((x > 1) ? 1 : 0)"


def test_a_yul_switch_is_a_branch_per_case():
    from blackheart.mathref.source import _yul_steps

    steps = _yul_steps(
        "switch x case 0 { y := 1 } case 1 { y := 2 } default { y := 3 }",
        {"x", "y"})
    assert isinstance(steps[0], Branch)
    assert isinstance(steps[0].otherwise[0], Branch)


def test_a_single_statement_if_and_else_model(tmp_path):
    """TickMath writes ``if (cond) x = ...;`` twenty times in a row."""
    source = tmp_path / "Bits.sol"
    source.write_text(
        "pragma solidity ^0.8.0;\n"
        "library Bits {\n"
        "    function pick(uint256 a, uint256 b) internal pure "
        "returns (uint256 z) {\n"
        "        z = a;\n"
        "        if (b > a) z = b;\n"
        "        else z = a + 1;\n"
        "    }\n"
        "}\n", encoding="utf-8")
    extracted = extract_function(str(source), "pick",
                                 params={"a": (1, 2), "b": (3, 4)})
    assert extracted.ok, extracted.reason
    branch = [step for step in extracted.model.steps
              if isinstance(step, Branch)][0]
    assert branch.otherwise, "the else arm was dropped"


def test_a_tuple_swap_is_two_writes(tmp_path):
    """``(a, b) = (b, a)`` sorts the inputs in every SqrtPriceMath function."""
    source = tmp_path / "Swap.sol"
    source.write_text(
        "pragma solidity ^0.8.0;\n"
        "library Swap {\n"
        "    function sort(uint256 a, uint256 b) internal pure "
        "returns (uint256 lo) {\n"
        "        if (a > b) (a, b) = (b, a);\n"
        "        lo = a;\n"
        "    }\n"
        "}\n", encoding="utf-8")
    extracted = extract_function(str(source), "sort",
                                 params={"a": (1, 2), "b": (3, 4)})
    assert extracted.ok, extracted.reason
    model = with_invariants(extracted.model, (MathInvariant(
        "sorted", "lo is the smaller input", "bound", "lo", "a + b",
        severity="low"),))
    result = run_math(model)
    assert result.verdict == NO_WITNESS, result.verdict_line()


def test_a_property_over_an_unbound_name_is_a_blind_model():
    """A sweep that could assert nothing is UNMODELLED, never a negative."""
    extracted = extract_function(str(FIXTURES / "AssemblyRounding.sol"),
                                 "divRoundingUp", contract="AssemblyRounding")
    model = with_invariants(extracted.model, (MathInvariant(
        "ghost", "a property over a name the model never bound", "residual",
        "ghost_value", tol=Fraction(0)),))
    result = run_math(model)
    assert result.verdict == UNMODELLED, result.verdict_line()
    assert result.asserted == 0


def test_the_guarded_iteration_twin_asserts_its_property():
    result = run_math(model_for("math-iteration-guarded"))
    assert result.verdict == NO_WITNESS, result.verdict_line()
    assert result.asserted == result.checked > 0


def test_a_bare_local_declaration_is_zero():
    extracted = _source("MulDivBranch.sol", "mulDiv", "MulDivBranch",
                        MathInvariant("r", "r", "residual", "result", tol=Fraction(0)),
                        wrap=True)
    names = [step.name for step in extracted.model.steps if isinstance(step, Assign)]
    # The named return is seeded to zero first (Solidity zero-initialises it).
    assert names[:3] == ["result", "prod0", "prod1"]
    assert extracted.model.steps[0].expr == "0"
    assert extracted.model.steps[1].expr == "0"


def test_an_undeclared_parameter_is_swept_over_a_derived_grid():
    extracted = extract_function(str(FIXTURES / "AssemblyRounding.sol"),
                                 "divRoundingUp", contract="AssemblyRounding")
    assert extracted.ok, extracted.reason
    assert extracted.derived_params == ("x", "y")
    assert "derived grid for x, y" in extracted.model.provenance
    values = dict((p.name, p.values) for p in extracted.model.params)
    assert 0 in values["x"] and 1 in values["x"] and UINT_MAX in values["x"]
    assert len(values["x"]) >= 6


def test_a_declared_parameter_is_not_replaced_by_the_derived_grid():
    extracted = extract_function(
        str(FIXTURES / "AssemblyRounding.sol"), "divRoundingUp",
        contract="AssemblyRounding", params={"x": (7,), "y": (2,)})
    assert extracted.derived_params == ()
    values = dict((p.name, p.values) for p in extracted.model.params)
    assert values == {"x": (7,), "y": (2,)}


def test_the_cli_reports_the_derived_grid(capsys):
    from blackheart.cli import main

    code = main(["math", "source", str(FIXTURES / "AssemblyRounding.sol"),
                 "--function", "divRoundingUp", "--contract", "AssemblyRounding",
                 "--invariant", "rounding:z:x / y:up"])
    out = capsys.readouterr().out
    assert code == 0
    assert "grid: derived for x, y" in out
    assert "NO WITNESS" in out


def test_the_cli_rounding_spec_accepts_an_exact_side_formula():
    from blackheart.cli import _math_invariant

    inv = _math_invariant("rounding:z:x / y:up")
    assert inv.expr == "z" and inv.other == "x / y" and inv.direction == "up"
    legacy = _math_invariant("rounding:assets * totalShares / totalAssets:down")
    assert legacy.other == "" and legacy.direction == "down"


def test_a_custom_error_revert_is_a_terminal_statement_not_a_gap(tmp_path):
    """`revert CustomError(a, b);` aborts the path; it is not unreadable.

    Every v0.8.4+ contract guards with a custom error, so counting it as an
    unreadable statement made those functions UNMODELLED for no reason.
    """
    from blackheart.mathref.source import extract_function

    source = tmp_path / "Guard.sol"
    source.write_text(
        """
pragma solidity ^0.8.0;
contract Guard {
    error TooBig(uint256 a, uint256 b);
    function half(uint256 x) external pure returns (uint256) {
        if (x > 100) revert TooBig(x, 100);
        return x / 2;
    }
}
""",
        encoding="utf-8",
    )
    model = extract_function(str(source), "half", contract="Guard")
    assert not model.gaps, [g.construct + " " + g.detail for g in model.gaps]


def test_an_imported_constant_is_read_and_an_embedded_division_is_the_reference():
    """A protocol keeps ``WAD`` in its own file; the arithmetic reader follows it.

    Both halves are load-bearing: without the imported constant the function is
    unbound and unmodelled, and without the embedded rewrite a rounding site
    inside ``b0 + mulDiv(...)`` has no reference to be judged against.
    """
    from blackheart.mathref import derive, source

    path = "tests/fixtures/math_imported/ImportedMath.sol"
    model = source.extract_function(path, "convertToB", contract="ImportedMath")
    assert model.model is not None, model.reason
    assert model.model.result == "b0 + mulDiv(alpha, supplySum, WAD)"
    reference = derive.reference_ratio(model.model.result)
    assert reference == "b0 + ((alpha) * (supplySum)) / (WAD)"
