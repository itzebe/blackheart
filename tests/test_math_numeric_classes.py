"""Two numeric classes a rounding table does not reach: sign, and convergence.

A signed division truncates toward zero, which rounds *up* for a negative
quotient -- and an unsigned sweep never produces a negative, so the class is
invisible unless the model carries the sign. A solver that stops before its own
update settles returns a number that is not the root it claims -- a property of
the loop, which no state-machine search can express.

Both are pairs: the vulnerable fixture breaks the derived invariant, the guarded
twin (one method different) holds it, and the pipeline carries the witness as a
lead, never as a finding.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.mathref import run_math
from blackheart.mathref.derive import derived_for
from blackheart.mathref.expr import INT, Evaluator, _parse
from blackheart.mathref.source import extract_function
from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURES = Path(__file__).parent / "fixtures"
SIGNED = FIXTURES / "math_signed"
SOLVER = FIXTURES / "math_solver"


def _evaluate(text: str, **values):
    return Evaluator(mode=INT, signed=True, wrap=True).evaluate(
        _parse(text), dict(values))


def _model(path: Path, function: str):
    extracted = extract_function(str(path), function,
                                 contract=path.stem)
    assert extracted.ok, extracted.reason
    return extracted.model


def _sweep(path: Path, function: str):
    model = _model(path, function)
    invariants = derived_for(function, model)
    assert invariants, "no invariant was derived for the fixture"
    return model, invariants, run_math(model, invariants=invariants)


def test_signed_arithmetic_wraps_and_shifts_like_solidity():
    assert _evaluate("-3 / 2") == -1          # truncates toward zero
    assert _evaluate("-3 % 2") == -1
    assert _evaluate("-1 >> 1") == -1          # arithmetic shift
    assert _evaluate("2 ** 255") == -(2 ** 255)  # two's-complement wrap
    assert _evaluate("1 << 255") == -(2 ** 255)


def test_a_signed_model_is_detected_only_when_every_integer_is_signed(tmp_path):
    model = _model(SIGNED / "TruncatingDiv.sol", "floorDiv")
    assert model.signed is True
    assert "signed arithmetic" in model.provenance

    mixed = tmp_path / "Mixed.sol"
    mixed.write_text(
        "pragma solidity ^0.8.19;\n"
        "contract Mixed {\n"
        "    function half(int256 a, uint256 b) public pure returns (int256) {\n"
        "        return a / int256(b);\n"
        "    }\n"
        "}\n", encoding="utf-8")
    extracted = extract_function(str(mixed), "half", contract="Mixed")
    assert extracted.ok, extracted.reason
    # A uint in the same body would be judged with the wrong wrap and the wrong
    # shift, so the model keeps the unsigned domain and says so.
    assert extracted.model.signed is False


def test_signed_inputs_are_swept_below_zero():
    model = _model(SIGNED / "TruncatingDiv.sol", "floorDiv")
    values = {value for param in model.params for value in param.values}
    assert {-1, -2, -3} <= values
    assert model.parameter_grid()[0]["a"] == 0  # smallest input first


def test_a_truncating_floor_division_breaks_the_declared_direction():
    _, invariants, outcome = _sweep(SIGNED / "TruncatingDiv.sol", "floorDiv")
    assert [i.inv_id for i in invariants] == ["floordiv-rounds-down"]
    assert outcome.verdict == "WITNESS"
    first = outcome.witnesses[0]
    # -1 / 2 is 0 in Solidity and -1/2 exactly; floor is -1, so 0 rounds up.
    assert first.params == {"a": -1, "b": 2}
    assert first.int_value == 0
    assert str(first.exact_value) == "-1/2"


def test_the_floor_corrected_twin_holds():
    _, _, outcome = _sweep(SIGNED / "FloorDiv.sol", "floorDiv")
    assert outcome.verdict == "NO_WITNESS"
    assert outcome.asserted > 0


def test_an_early_stopping_sqrt_breaks_its_definition():
    _, invariants, outcome = _sweep(SOLVER / "EarlyStopSqrt.sol", "sqrt")
    assert {i.inv_id for i in invariants} == {
        "sqrt-below-argument", "sqrt-above-argument"}
    assert outcome.verdict == "WITNESS"
    first = outcome.witnesses[0]
    assert first.inv_id == "sqrt-below-argument"
    # sqrt(2) is 1; the early stop returns 2, and 2*2 > 2.
    assert first.params == {"a": 2}
    assert first.int_value == 2


def test_a_converging_sqrt_holds():
    _, _, outcome = _sweep(SOLVER / "ConvergingSqrt.sol", "sqrt")
    assert outcome.verdict == "NO_WITNESS"
    assert outcome.asserted > 0


def test_an_accumulator_loop_derives_no_convergence_invariant(tmp_path):
    source = tmp_path / "Acc.sol"
    source.write_text(
        "pragma solidity ^0.8.19;\n"
        "contract Acc {\n"
        "    function calcTotal(uint256 n, uint256 x) public pure returns "
        "(uint256 s) {\n"
        "        uint256 i = 0;\n"
        "        while (i < n) {\n"
        "            s = s + x;\n"
        "            i = i + 1;\n"
        "        }\n"
        "    }\n"
        "}\n", encoding="utf-8")
    extracted = extract_function(str(source), "calcTotal", contract="Acc")
    assert extracted.ok, extracted.reason
    # A sum has no fixed point to owe; deriving one would fire on every loop.
    assert derived_for("calcTotal", extracted.model) == ()


@pytest.mark.parametrize("name, expected", [
    ("TruncatingDiv.sol", "math-rounding-direction"),
    ("EarlyStopSqrt.sol", "math-solver-root"),
])
def test_the_pipeline_carries_the_numeric_witness_as_a_lead(name, expected):
    root = SIGNED if (SIGNED / name).exists() else SOLVER
    result = run_source_pipeline(PipelineConfig(
        source_path=str(root / name), math=True))
    witnesses = result.math["witnesses"]
    assert witnesses, [s.to_dict() for s in result.stages]
    assert witnesses[0]["rule"] == expected
    assert result.status == "CERTIFIED_LEAD"
    assert result.invariant_id.startswith("math:")


@pytest.mark.parametrize("name", ["FloorDiv.sol", "ConvergingSqrt.sol"])
def test_the_guarded_twin_is_not_upgraded(name):
    root = SIGNED if (SIGNED / name).exists() else SOLVER
    result = run_source_pipeline(PipelineConfig(
        source_path=str(root / name), math=True))
    assert result.math["witnesses"] == []
    assert result.status != "CERTIFIED_LEAD"
    assert result.status != "NO_VIOLATION" or result.math["swept"]
