"""`proof lean`: emit an obligation, and check it only when Lean exists.

The bar: the emitted file is a statement with an open goal, never a proof; a
missing Lean is UNAVAILABLE; a compile error is FAILED; a file that still leans
on ``sorry`` is OPEN_GOALS; only a clean compile is PROVEN.
"""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from blackheart.mathref import extract_function
from blackheart.mathref.model import (
    Assign, Iterate, MathInvariant, MathModel, MathParam,
)
from blackheart.proof import lean as lean_module
from blackheart.proof.lean import (
    EmitError, FAILED, OPEN_GOALS, PROVEN, UNAVAILABLE, check_lean, emit_lean,
)

FIXTURES = Path(__file__).parent / "fixtures" / "math"
ROUNDING = MathInvariant(inv_id="rounding-z", title="z rounds up",
                         kind="rounding", expr="z", other="x / y",
                         direction="up")


def _model():
    return extract_function(str(FIXTURES / "DeployedRoundingGuarded.sol"),
                            "divUp", params={"x": (0, 1), "y": (1, 2)},
                            invariants=(ROUNDING,)).model


def _fake_lean(tmp_path: Path, body: str) -> str:
    path = tmp_path / "lean"
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def test_the_emitted_file_is_a_statement_with_an_open_goal():
    text = emit_lean(_model())
    assert "def DeployedRoundingGuarded_divUp" in text
    assert "theorem DeployedRoundingGuarded_divUp_rounding_z" in text
    assert "sorry" in text
    assert "not a proof" in text.lower() or "STATEMENT" in text


def test_a_missing_lean_is_unavailable_not_clean(monkeypatch):
    monkeypatch.setattr(lean_module, "_resolve_lean", lambda: None)
    check = check_lean(emit_lean(_model()))
    assert check.status == UNAVAILABLE
    assert not check.proven


def test_a_clean_compile_is_proven(monkeypatch, tmp_path):
    binary = _fake_lean(tmp_path, "exit 0\n")
    monkeypatch.setattr(lean_module, "_resolve_lean", lambda: binary)
    check = check_lean(emit_lean(_model()), keep=str(tmp_path))
    assert check.status == PROVEN
    assert check.proven


def test_a_sorry_is_an_open_goal_not_a_proof(monkeypatch, tmp_path):
    binary = _fake_lean(tmp_path, "echo \"warning: declaration uses 'sorry'\"\nexit 0\n")
    monkeypatch.setattr(lean_module, "_resolve_lean", lambda: binary)
    check = check_lean(emit_lean(_model()), keep=str(tmp_path))
    assert check.status == OPEN_GOALS
    assert not check.proven


def test_a_compile_error_is_failed(monkeypatch, tmp_path):
    binary = _fake_lean(tmp_path, "echo 'error: unknown identifier' >&2\nexit 1\n")
    monkeypatch.setattr(lean_module, "_resolve_lean", lambda: binary)
    check = check_lean(emit_lean(_model()), keep=str(tmp_path))
    assert check.status == FAILED
    assert "unknown identifier" in check.output


def test_an_iteration_has_no_translation_and_says_so():
    model = MathModel(
        name="loop", params=(MathParam("x", (0, 1)),), constants={},
        steps=(Iterate(body=(Assign("x", "x + 1"),), until="x > 2"),),
        result="x", invariants=())
    with pytest.raises(EmitError):
        emit_lean(model)


def test_the_check_writes_the_file_it_checked(monkeypatch, tmp_path):
    binary = _fake_lean(tmp_path, "exit 0\n")
    monkeypatch.setattr(lean_module, "_resolve_lean", lambda: binary)
    check = check_lean(emit_lean(_model()), keep=str(tmp_path))
    assert Path(check.path).exists()
    assert "DeployedRoundingGuarded_divUp" in Path(check.path).read_text()
