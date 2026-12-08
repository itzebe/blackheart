"""The recall benchmark: its arithmetic, and the crash it found on real code.

The scorecard is only worth the honesty of its classification, so most of these
tests are about the boundaries: a truncated search is not a clean result, a
witness against the wrong contract is not a hit, and a patched twin that reports
a violation is not a pass.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from blackheart.assurance.certify import build_alphabet
from blackheart.benchmark import Case, Outcome, classify, load_manifest, run_case

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "benchmarks" / "historical" / "manifest.json"


def _case(**kw) -> Case:
    base = dict(id="c", title="c", klass="reentrancy", contract="Bank",
                expect_contracts=("Bank",))
    base.update(kw)
    return Case(**base)


def _result(status: str, invariant: str = "", *, certificate=None,
            coverage=None, reasons=None) -> SimpleNamespace:
    return SimpleNamespace(status=status, invariant_id=invariant,
                           certificate=certificate or {},
                           model_coverage=coverage or {"complete": True},
                           reasons=reasons or [])


# --------------------------------------------------------------------------- #
# The manifest
# --------------------------------------------------------------------------- #

def test_the_shipped_manifest_loads_and_pins_every_remote_case():
    cases = load_manifest(MANIFEST)
    assert len(cases) >= 10
    for case in cases:
        if case.source:
            assert (MANIFEST.parent / case.source).exists(), case.id
        else:
            assert case.repo.startswith("https://") and len(case.commit) == 40, case.id
    kinds = {c.kind for c in cases}
    assert {"historical", "training"} <= kinds


def test_a_duplicate_id_is_rejected(tmp_path):
    payload = {"cases": [{"id": "x", "contract": "A", "source": "src"},
                         {"id": "x", "contract": "B", "source": "src"}]}
    path = tmp_path / "m.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match="duplicate"):
        load_manifest(path)


def test_a_case_with_no_source_and_no_pin_is_rejected(tmp_path):
    payload = {"cases": [{"id": "x", "contract": "A"}]}
    path = tmp_path / "m.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match="pinned commit"):
        load_manifest(path)


# --------------------------------------------------------------------------- #
# The classification
# --------------------------------------------------------------------------- #

def test_a_witness_against_the_case_contract_is_a_hit():
    outcome, _ = classify(_result("REPRODUCED", "Bank:outflow:IERC20"), _case())
    assert outcome is Outcome.HIT


def test_a_witness_against_another_contract_is_not_a_hit():
    outcome, reason = classify(_result("REPRODUCED", "Token:conservation"), _case())
    assert outcome is Outcome.HIT_ELSEWHERE
    assert "Token:conservation" in reason


def test_a_truncated_search_is_never_a_clean_result():
    result = _result("NO_VIOLATION",
                     certificate={"truncated_reason": "sequence budget exhausted"})
    outcome, reason = classify(result, _case())
    assert outcome is Outcome.BUDGET_EXHAUSTED
    assert "budget" in reason


def test_an_incomplete_model_is_reported_as_unmodelled_not_clean():
    result = _result("NO_VIOLATION",
                     coverage={"complete": False, "reason": "balanceOf unmodelled"})
    outcome, reason = classify(result, _case())
    assert outcome is Outcome.UNMODELLED
    assert "balanceOf" in reason


def test_a_clean_run_is_a_hit_for_a_patched_twin():
    outcome, _ = classify(_result("NO_VIOLATION"), _case(expect_safe=True))
    assert outcome is Outcome.HIT


def test_a_violation_in_a_patched_twin_is_not_a_pass():
    outcome, reason = classify(_result("REPRODUCED", "Bank:outflow:IERC20"),
                               _case(expect_safe=True))
    assert outcome is Outcome.HIT_ELSEWHERE
    assert "patched twin" in reason


# --------------------------------------------------------------------------- #
# The crash this benchmark found: an array parameter made the alphabet unhashable
# --------------------------------------------------------------------------- #

def test_an_array_parameter_does_not_crash_the_alphabet():
    op = SimpleNamespace(name="enterMarkets",
                         actors=["attacker"],
                         param_domain={"markets": [["0xaa", "0xbb"], ["0xcc"]]})
    target = SimpleNamespace(ops=lambda: [op])
    alphabet = build_alphabet(target, max_assignments=8)
    assert alphabet
    markets = [e.params["markets"] for e in alphabet]
    # Both declared arrays are covered, and a repeated assignment is not repeated.
    assert ["0xaa", "0xbb"] in markets and ["0xcc"] in markets
    assert len(markets) == len({tuple(m) for m in markets})


# --------------------------------------------------------------------------- #
# One real run, on a local training case
# --------------------------------------------------------------------------- #

def test_a_local_training_case_is_reproduced_end_to_end(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"cases": [{
        "id": "bank",
        "title": "historical-corpus bank",
        "class": "reentrancy",
        "kind": "training",
        "source": str(REPO_ROOT / "harnesses" / "historical-corpus" / "src"),
        "contract": "VulnerableBank",
        "protocol": True,
        "max_depth": 3,
        "expect_contracts": ["VulnerableBank"],
    }]}))
    case = load_manifest(manifest)[0]
    result = run_case(case, tmp_path, workdir=tmp_path / "run")
    assert result.outcome is Outcome.HIT, result.reason
    assert result.invariant_id.startswith("VulnerableBank")
    assert result.steps >= 1
