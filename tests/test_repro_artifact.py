"""Proof-carrying reproduction: the exact commands, inputs and environment.

The bar: a clean artifact reproduces; a changed input, a changed environment, a
changed exit code or a missing expected line is a MISMATCH naming the change; a
missing tool is UNAVAILABLE, which is neither a pass nor a failure.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from blackheart.repro.artifact import (
    MISMATCH, REPRODUCED, UNAVAILABLE, Artifact, Command, build_artifact,
    environment, verify,
)


def _print(text: str) -> Command:
    return Command((sys.executable, "-c", f"print({text!r})"), expect=text)


def test_a_clean_artifact_reproduces(tmp_path: Path):
    artifact = build_artifact("clean", "PROVEN over the domain",
                              [_print("PROVEN over the domain")], [])
    check = verify(artifact, cwd=tmp_path)
    assert check.status == REPRODUCED
    assert check.reproduced
    assert len(check.runs) == 1


def test_a_changed_expectation_is_a_mismatch(tmp_path: Path):
    artifact = build_artifact("changed", "x",
                              [Command((sys.executable, "-c", "print('other')"),
                                       expect="expected")], [])
    check = verify(artifact, cwd=tmp_path)
    assert check.status == MISMATCH
    assert "did not print" in check.detail


def test_a_changed_input_is_a_mismatch_naming_the_file(tmp_path: Path):
    source = tmp_path / "input.txt"
    source.write_text("one")
    artifact = build_artifact("input", "v", [_print("v")], [source])
    source.write_text("two")
    check = verify(artifact, cwd=tmp_path)
    assert check.status == MISMATCH
    assert any("input changed" in entry for entry in check.changed)


def test_a_missing_tool_is_unavailable_not_clean(tmp_path: Path):
    artifact = build_artifact("missing", "v",
                              [Command(("definitely-not-a-real-binary-xyz",))], [])
    check = verify(artifact, cwd=tmp_path)
    assert check.status == UNAVAILABLE
    assert not check.reproduced


def test_a_changed_exit_code_is_a_mismatch(tmp_path: Path):
    artifact = build_artifact("exit", "v",
                              [Command((sys.executable, "-c", "raise SystemExit(3)"),
                                       exit_code=0)], [])
    check = verify(artifact, cwd=tmp_path)
    assert check.status == MISMATCH
    assert "exited 3" in check.detail


def test_the_artifact_round_trips_through_json(tmp_path: Path):
    artifact = build_artifact("round", "v", [_print("v")], [])
    path = artifact.write(tmp_path / "artifact.json")
    restored = Artifact.read(path)
    assert restored == artifact
    payload = json.loads(path.read_text())
    assert payload["environment_hash"]
    assert restored.env == environment()


def test_an_empty_command_is_refused(tmp_path: Path):
    artifact = build_artifact("empty", "v", [Command(())], [])
    check = verify(artifact, cwd=tmp_path)
    assert check.status == MISMATCH
    assert "empty command" in check.detail


def test_a_missing_input_is_refused_at_build_time(tmp_path: Path):
    import pytest
    with pytest.raises(FileNotFoundError):
        build_artifact("missing", "v", [], [tmp_path / "nope.txt"])
