"""The exact-rational differential inside the source pipeline.

The class it closes is a numerics-defined invariant: a conversion that rounds in
the wrong direction is a defect of the arithmetic, and no search over operations
can express it. The acceptance bar is a pair -- the vulnerable fixture breaks the
derived rounding invariant, the guarded twin (one method different) holds it --
and the pipeline carries the witness as a lead, never as a finding.
"""

from __future__ import annotations

from fractions import Fraction
from pathlib import Path

from blackheart.mathref.derive import (
    ROUNDING_BY_FUNCTION, derived_invariant, reference_ratio,
)
from blackheart.mathref.source import extract_function
from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURES = Path(__file__).parent / "fixtures" / "math_rounding"
VULNERABLE = FIXTURES / "RoundingUpVault.sol"
GUARDED = FIXTURES / "RoundingDownVault.sol"


def _run(path: Path, *, math: bool = True):
    return run_source_pipeline(PipelineConfig(source_path=str(path), math=math))


def test_the_differential_catches_a_rounding_up_conversion():
    result = _run(VULNERABLE)
    witnesses = result.math["witnesses"]
    assert witnesses, [s.to_dict() for s in result.stages]
    first = witnesses[0]
    assert first["rule"] == "math-rounding-direction"
    assert first["invariant"] == "converttoshares-rounds-down"
    assert first["function"] == "RoundingUpVault.convertToShares"
    # The bias is written into the formula, so the exact run of the same
    # expression breaks it too: an algorithm defect, not an integer artefact.
    assert first["attribution"] == "algorithm"
    assert first["reference"] == "assets * supply / totalAssets"
    params = first["params"]
    exact_ratio = Fraction(params["assets"] * params["totalSupply"],
                           params["totalAssets"])
    assert Fraction(first["integer"]) > exact_ratio
    assert result.status == "CERTIFIED_LEAD"
    assert result.invariant_id == "math:converttoshares-rounds-down"


def test_the_guarded_twin_sweeps_clean():
    result = _run(GUARDED)
    assert result.math["witnesses"] == []
    stage = next(s for s in result.stages if s.stage == "math")
    assert stage.status == "NO_WITNESS"
    assert sum(s["checked"] for s in result.math["swept"]) > 0
    assert result.status == "NO_VIOLATION"


def test_the_pair_differs_in_one_method():
    up = (VULNERABLE).read_text()
    down = (GUARDED).read_text()
    up_lines = [line.strip() for line in up.splitlines()
                if line.strip().startswith("return")]
    down_lines = [line.strip() for line in down.splitlines()
                  if line.strip().startswith("return")]
    assert len(up_lines) == len(down_lines) == 1
    assert up_lines[0] != down_lines[0]


def test_without_math_the_stage_is_absent():
    result = _run(VULNERABLE, math=False)
    assert result.math == {}
    assert not [s for s in result.stages if s.stage == "math"]


def test_a_state_read_is_swept_as_an_input_not_assumed():
    model = extract_function(str(VULNERABLE), "convertToShares",
                             contract="RoundingUpVault")
    assert model.model is not None, model.reason
    names = [param.name for param in model.model.params]
    assert names == ["assets", "totalAssets", "totalSupply"]
    assert "state swept as input" in model.model.provenance
    assert set(model.derived_params) == {"assets", "totalAssets", "totalSupply"}


def test_an_unbound_name_in_the_result_is_a_named_gap(tmp_path):
    source = tmp_path / "Unbound.sol"
    source.write_text(
        "pragma solidity ^0.8.19;\n"
        "contract Unbound {\n"
        "    function rate(uint256 x) public view returns (uint256) {\n"
        "        return x * mystery;\n"
        "    }\n"
        "}\n")
    model = extract_function(str(source), "rate", contract="Unbound")
    # ``mystery`` is not a state variable, so it cannot be swept: the model is
    # refused with the name, instead of passing extraction and raising at run time.
    assert model.model is None
    assert any(gap.construct == "unbound-identifier" and gap.statement == "mystery"
               for gap in model.gaps)


def test_the_rounding_table_names_the_direction():
    assert ROUNDING_BY_FUNCTION["converttoshares"] == "down"
    assert ROUNDING_BY_FUNCTION["previewwithdraw"] == "up"
    assert reference_ratio("(a * b + c - 1) / c") == "a * b / c"
    assert reference_ratio("(a * b - 1) / c + 1") == "a * b / c"
    assert reference_ratio("a * b / c") == "a * b / c"
    assert reference_ratio("a * b") is None


def test_a_charge_rounding_down_is_the_mirror_case(tmp_path):
    """``previewWithdraw`` must round up; rounding down hands the caller extra."""
    source = tmp_path / "Charge.sol"
    source.write_text(
        "pragma solidity ^0.8.19;\n"
        "contract Charge {\n"
        "    uint256 public totalSupply;\n"
        "    uint256 public totalAssets;\n"
        "    function previewWithdraw(uint256 assets) public view returns (uint256) {\n"
        "        require(totalAssets > 0, \"no assets\");\n"
        "        return assets * totalSupply / totalAssets;\n"
        "    }\n"
        "}\n")
    model = extract_function(str(source), "previewWithdraw", contract="Charge")
    assert model.model is not None, model.reason
    invariant = derived_invariant("previewWithdraw", model.model)
    assert invariant.direction == "up"
    from blackheart.mathref import run_math

    outcome = run_math(model.model, invariants=(invariant,))
    assert outcome.verdict == "WITNESS", outcome.reason
