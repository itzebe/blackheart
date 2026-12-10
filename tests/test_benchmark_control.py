"""The benchmark's patched-twin control: a fix that holds is not a hit on the bug.

A case may declare a ``control_patch``. The same search runs on a copy of the
source with the fix applied; if the violation reproduces there, the "fix" did not
fix anything and the case is ``HIT_ELSEWHERE``, not a hit. A patch that does not
find its anchor is an error, never a silent no-op.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.benchmark.corpus import Case, CaseResult, Outcome, load_manifest
from blackheart.benchmark.run import _checkout_root, apply_control_patch


def test_a_control_patch_is_applied_to_a_copy_not_the_original(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.sol").write_text("uint x = 1;\n", encoding="utf-8")
    dest = tmp_path / "dest"
    applied = apply_control_patch(src, dest, [
        {"file": "A.sol", "find": "uint x = 1;", "replace": "uint x = 2;"},
    ])
    assert applied == ["A.sol"]
    assert (src / "A.sol").read_text() == "uint x = 1;\n"  # original untouched
    assert (dest / "A.sol").read_text() == "uint x = 2;\n"


def test_a_patch_with_no_anchor_is_an_error_not_a_noop(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.sol").write_text("uint x = 1;\n", encoding="utf-8")
    with pytest.raises(ValueError, match="anchor not found"):
        apply_control_patch(src, tmp_path / "dest", [
            {"file": "A.sol", "find": "uint x = 99;", "replace": "uint x = 2;"},
        ])


def test_the_patch_is_relative_to_the_checkout_root_not_the_scanned_subdir(tmp_path):
    checkout = tmp_path / "repo"
    scanned = checkout / "contracts"
    scanned.mkdir(parents=True)
    assert _checkout_root(scanned, "contracts") == checkout
    assert _checkout_root(scanned, "") == scanned


def test_a_manifest_case_round_trips_its_control_patch(tmp_path):
    manifest = tmp_path / "m.json"
    manifest.write_text(
        '{"cases": [{"id": "c", "contract": "C", "source": "src", '
        '"control_patch": [{"file": "C.sol", "find": "a", "replace": "b"}]}]}',
        encoding="utf-8")
    (tmp_path / "src").mkdir()
    case = load_manifest(manifest)[0]
    assert case.control_patch == ({"file": "C.sol", "find": "a", "replace": "b"},)
    assert case.to_dict()["control_patch"][0]["file"] == "C.sol"


def test_a_case_result_reports_its_control_fields():
    case = Case(id="c", title="t", klass="k", contract="C", source="src")
    result = CaseResult(case, Outcome.HIT, control_status="NO_VIOLATION",
                        control_reproduced=False, control_clean=True)
    payload = result.to_dict()
    assert payload["control_status"] == "NO_VIOLATION"
    assert payload["control_reproduced"] is False
    assert payload["control_clean"] is True
