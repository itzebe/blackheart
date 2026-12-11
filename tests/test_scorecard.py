"""The rating is arithmetic over evidence, and it refuses to hide a gap.

A dimension without an artifact is UNMEASURED and excluded; a false clean (a
complete model reporting no violation on a real incident) disqualifies the whole
rating, because an average can launder a wrong clean into a respectable number.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart import scorecard
from blackheart.capability import Capability

ROOT = Path(__file__).resolve().parent.parent


def _case(cid, kind, outcome, *, model_complete=True, control_clean=None, cls="logic"):
    return {
        "id": cid, "kind": kind, "class": cls, "outcome": outcome,
        "model_complete": model_complete, "control_clean": control_clean,
        "control_status": "NO_VIOLATION" if control_clean else "",
    }


def _write(tmp_path, cases, safe=()):
    data = {"generated": "2026-12-11", "results": cases,
            "by_outcome": {}, "hits": 0, "cases": len(cases)}
    (tmp_path / "scorecard.json").write_text(json.dumps(data), encoding="utf-8")
    (tmp_path / "manifest.json").write_text(
        json.dumps({"version": 1, "cases": [
            {"id": cid, "expect_safe": True} for cid in safe
        ]}), encoding="utf-8")
    return str(tmp_path / "scorecard.json")


def test_detection_counts_only_historical_cases(tmp_path):
    path = _write(tmp_path, [
        _case("h1", "historical", "HIT"),
        _case("h2", "historical", "UNMODELLED", model_complete=False),
        _case("t1", "training", "HIT"),
    ])
    rating = scorecard.collect(benchmark=path, findings_root=str(tmp_path / "none"))
    det = rating.by_key("detection")
    assert det.value == 5.0
    assert det.raw["historical_cases"] == 2
    assert det.raw["hits"] == 1


def test_a_false_clean_disqualifies_the_whole_rating(tmp_path):
    path = _write(tmp_path, [
        _case("h1", "historical", "HIT"),
        _case("h2", "historical", "NO_VIOLATION", model_complete=True),
    ])
    rating = scorecard.collect(benchmark=path, findings_root=str(tmp_path / "none"))
    assert rating.by_key("detection").disqualified
    assert rating.total is None
    assert rating.disqualified[0].key == "detection"


def test_a_miss_with_an_incomplete_model_is_not_a_false_clean(tmp_path):
    path = _write(tmp_path, [
        _case("h1", "historical", "HIT"),
        _case("h2", "historical", "NO_VIOLATION", model_complete=False),
    ])
    rating = scorecard.collect(benchmark=path, findings_root=str(tmp_path / "none"))
    assert not rating.by_key("detection").disqualified
    assert rating.total is not None


def test_unmeasured_dimensions_are_excluded_from_both_sides(tmp_path):
    path = _write(tmp_path, [_case("h1", "historical", "HIT")])
    rating = scorecard.collect(
        benchmark=path, findings_root=str(tmp_path / "none"), lift=str(tmp_path / "n.json")
    )
    assert rating.by_key("reverse_engineering").value is None
    assert rating.measured_weight < sum(scorecard.WEIGHTS.values())
    # The total is the mean over the measured dimensions only.
    measured = [m for m in rating.dimensions if m.measured]
    expected = sum(m.value * scorecard.WEIGHTS[m.key] for m in measured) / sum(
        scorecard.WEIGHTS[m.key] for m in measured)
    assert rating.total == pytest.approx(expected)


def test_proof_counts_a_hit_without_a_control_as_unproven(tmp_path):
    path = _write(tmp_path, [
        _case("h1", "historical", "HIT", control_clean=True),
        _case("h2", "historical", "HIT", control_clean=None),
        _case("h3", "historical", "HIT", control_clean=None),
        _case("h4", "historical", "HIT", control_clean=True),
    ], safe=("h4",))
    rating = scorecard.collect(benchmark=path, findings_root=str(tmp_path / "none"))
    proof = rating.by_key("proof")
    assert proof.raw["vulnerable_hits"] == 3
    assert proof.value == pytest.approx(10.0 / 3.0)
    assert set(proof.raw["uncontrolled"]) == {"h2", "h3"}


def test_a_capability_without_evidence_disqualifies_honesty(monkeypatch):
    rows = (
        Capability("a", "yes", "does a", "tests/test_x.py", ""),
        Capability("b", "partial", "does b", "", "not yet"),
    )
    monkeypatch.setattr("blackheart.capability.CAPABILITIES", rows)
    m = scorecard.honesty_from_capability()
    assert m.disqualified and m.value == 0.0
    assert m.raw["unevidenced"] == ["b"]


def test_the_real_repository_is_rated_over_the_real_evidence():
    rating = scorecard.collect()
    det = rating.by_key("detection")
    assert det.measured, "the repository's benchmark scorecard must be readable"
    assert rating.total is not None
    assert 0.0 <= rating.total <= 10.0


def test_record_appends_a_verifiable_entry(tmp_path):
    path = _write(tmp_path, [_case("h1", "historical", "HIT")])
    rating = scorecard.collect(benchmark=path, findings_root=str(tmp_path / "none"))
    log_path = tmp_path / "rating.jsonl"
    scorecard.record(rating, str(log_path))
    from blackheart.integrity import verify_chain

    result = verify_chain(log_path)
    assert result.ok, result
    entry = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
    assert entry["content"]["rating"] == pytest.approx(rating.total, abs=1e-3)


def test_the_cli_exits_two_on_a_false_clean(tmp_path):
    path = _write(tmp_path, [
        _case("h1", "historical", "NO_VIOLATION", model_complete=True)])
    out = subprocess.run(
        [sys.executable, "-m", "blackheart", "scorecard", "--benchmark", path,
         "--findings-dir", str(tmp_path / "none")],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert out.returncode == 2
    assert "DISQUALIFIED detection" in out.stderr
