"""A ternary whose branch is a full-precision library call is modelled.

The shape `shares = c ? amount : Math.mulDiv(amount, supply, nav)` is how every
share-pricing vault is written, and `Math.mulDiv` is OpenZeppelin's full-precision
helper (a tuple-returning `mul512` plus inline assembly). On the real Plyra vault
this statement dropped `deposit`/`withdraw` when `Math` lived in a dependency whose
body was not composed. This fixture keeps `Math` in the tree (so it is composed)
and pins the model's handling of the call site, so a regression in
ternary-with-library-call parsing is caught here rather than on a live target.
"""

from pathlib import Path

from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURE = Path(__file__).parent / "fixtures" / "math_ternary"


def test_a_ternary_with_a_full_precision_library_call_models(tmp_path):
    result = run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE),
        contract_name="Vault",
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    coverage = result.model_coverage or {}
    gaps = coverage.get("gaps") or []
    assert gaps == [], [g.get("reason") for g in gaps]
    summary = coverage.get("summary") or {}
    assert summary.get("modelled_functions", 0) >= 1


def test_math_library_builtins_are_exact():
    import importlib

    synth = importlib.import_module("blackheart.ingest.synthesize")
    built = synth._math_library_builtin
    assert built("mulDiv__uint256_uint256_uint256", [6, 7, 2]) == 21
    assert built("mulDiv", [1, 1, 1]) == 1
    assert built("mulDivRoundingUp", [1, 1, 2]) == 1
    assert built("sqrt", [17]) == 4
    assert built("min", [3, 5]) == 3
    assert built("max", [3, 5]) == 5
    assert built("average", [2, 4]) == 3
    assert built("mulDiv", [1, 2, 0]) is None  # division by zero stays a gap


def test_a_ternary_assignment_keeps_its_condition():
    # The fork must keep the *condition*: reading only the call branch would model
    # `shares = mulDiv(...)` unconditionally -- a silent wrong model, worse than a
    # gap. The effect value must be a ternary whose else branch is the call.
    import importlib

    synth = importlib.import_module("blackheart.ingest.synthesize")
    effects, calls, ordered, unmodelled, guards, guard_text = [], [], [], [], [], []
    synth._parse_simple(
        "uint256 shares = (supply == 0 || nav == 0) ? amount : mulDiv(amount, supply, nav);",
        None, guards, guard_text, effects, calls, ordered, unmodelled,
        allow_guard=True, allow_locals=True, opaques={}, structs={},
        local_types={}, aliases={},
        state_names=frozenset({"totalShares", "trancheNav", "balanceOf"}),
        internal_names=frozenset({"mulDiv", "mul512"}),
    )
    assert unmodelled == []
    (effect,) = effects
    assert effect.value[0] == "ternary"
    assert effect.value[3][0] == "call" and effect.value[3][1] == "mulDiv"
