"""An external fork spec must pass the authorization gate before any RPC runs."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.cli import _fork_spec_blocker
from blackheart.repro import CASES


def _record(tmp_path: Path, asset: str, status: str = "AUTHORIZED") -> str:
    record = {
        "program": "Test Program",
        "platform": "test",
        "target_url": "https://example.test",
        "scope_url": "https://example.test/scope",
        "program_active": True,
        "safe_harbor": True,
        "zero_cost": True,
        "nigerian_eligible": True,
        "payout_feasible": True,
        "asset_classes": {asset: status},
        "evidence": ["official scope read 2026-12-10"],
        "verified": True,
    }
    path = tmp_path / "authz.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return str(path)


def test_the_built_in_corpus_needs_no_authorization() -> None:
    assert _fork_spec_blocker([], [], None, None) == ""


def test_an_external_spec_without_authorization_is_blocked(tmp_path: Path) -> None:
    spec = tmp_path / "case.json"
    spec.write_text(json.dumps(CASES[0].to_dict()), encoding="utf-8")
    blocker = _fork_spec_blocker([], [str(spec)], None, None)
    assert blocker.startswith("BLOCKED")
    assert "--authorization" in blocker


def test_an_unreadable_record_is_blocked(tmp_path: Path) -> None:
    spec = tmp_path / "case.json"
    spec.write_text("{}", encoding="utf-8")
    blocker = _fork_spec_blocker([], [str(spec)], str(tmp_path / "missing.json"), None)
    assert blocker.startswith("BLOCKED")
    assert "unreadable" in blocker


def test_an_out_of_scope_asset_is_blocked(tmp_path: Path) -> None:
    spec = tmp_path / "case.json"
    spec.write_text("{}", encoding="utf-8")
    record = _record(tmp_path, "https://in-scope.example", "OUT_OF_SCOPE")
    blocker = _fork_spec_blocker([], [str(spec)], record, "https://in-scope.example")
    assert blocker.startswith("BLOCKED")
    assert "OUT_OF_SCOPE" in blocker


def test_an_authorized_asset_passes_the_gate(tmp_path: Path) -> None:
    spec = tmp_path / "case.json"
    spec.write_text("{}", encoding="utf-8")
    record = _record(tmp_path, "https://in-scope.example")
    assert _fork_spec_blocker([], [str(spec)], record, "https://in-scope.example") == ""


def test_cli_external_spec_without_authorization_exits_2(tmp_path: Path) -> None:
    spec = tmp_path / "case.json"
    spec.write_text(json.dumps(CASES[0].to_dict()), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "fork-repro", "--spec", str(spec)],
        capture_output=True, text=True,
    )
    assert result.returncode == 2, result.stdout + result.stderr
    assert "BLOCKED" in result.stderr
