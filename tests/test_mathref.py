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
    MathInvariant,
    MathModel,
    MathParam,
    MathRevert,
    extract_function,
    run_math,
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
def test_the_guarded_twin_is_clean_and_exact(name):
    result = run_math(model_for(name))
    assert result.verdict == NO_WITNESS, result.verdict_line()
    assert result.max_relative_error == 0, "the guarded twin must not drift from exact"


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


def test_inline_assembly_is_a_named_gap_with_its_file_and_line(tmp_path):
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
                                 params={"x": (1,), "y": (1,)})
    assert not extracted.ok
    gap = extracted.gaps[0]
    assert gap.construct == "inline-assembly"
    assert gap.line == 4
    assert str(source) in gap.label()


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


def test_a_parameter_with_no_sweep_is_unnmodelled_not_assumed(tmp_path):
    source = tmp_path / "One.sol"
    source.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract One { function f(uint256 a) public pure returns (uint256) "
        "{ return a; } }\n", encoding="utf-8")
    extracted = extract_function(str(source), "f", params={})
    assert not extracted.ok
    assert "no sweep" in extracted.reason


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
