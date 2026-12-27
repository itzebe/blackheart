"""Believe nothing until it survives an attempt to break it.

The bar: a claim is believed only after a real falsification attempt; an untested
claim is not believed; a stale or absent ledger refuses the target; and a
pipeline run cannot call an unfalsified target clean.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart.belief import (
    BeliefError,
    BeliefLedger,
    believe,
    require_belief,
    tree_digest,
)
from blackheart.pipeline import PipelineConfig, run_source_pipeline

ROOT = Path(__file__).resolve().parent.parent

VAULT = """
contract Vault {
    address public owner;
    uint256 public totalAssets;
    mapping(address => uint256) public balances;
    function setOwner(address o) external { owner = o; }
    function deposit(uint256 a) external { balances[msg.sender] += a; totalAssets += a; }
    function drain() external { require(msg.sender == owner); payable(msg.sender).transfer(address(this).balance); }
}
"""


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "blackheart", *args],
                          capture_output=True, text=True, cwd=ROOT)


def test_believe_marks_survived_and_refuted(tmp_path: Path):
    path = tmp_path / "V.sol"
    path.write_text(VAULT, encoding="utf-8")
    ledger = believe(path)
    assert ledger.status == "TESTED"
    assert ledger.tested
    assert any("drain" in claim.statement for claim in ledger.believed)
    assert any("setOwner" in claim.statement for claim in ledger.refuted)


def test_believe_is_untested_without_claims(tmp_path: Path):
    empty = tmp_path / "empty"
    empty.mkdir()
    ledger = believe(empty)
    assert ledger.status == "UNTESTED"
    assert not ledger.tested
    assert ledger.reasons


def test_require_belief_refuses_an_absent_ledger(tmp_path: Path):
    path = tmp_path / "V.sol"
    path.write_text(VAULT, encoding="utf-8")
    with pytest.raises(BeliefError, match="no belief ledger"):
        require_belief(path, None)


def test_require_belief_refuses_an_untested_ledger(tmp_path: Path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(BeliefError, match="UNTESTED"):
        require_belief(empty, believe(empty))


def test_require_belief_refuses_a_stale_ledger(tmp_path: Path):
    path = tmp_path / "V.sol"
    path.write_text(VAULT, encoding="utf-8")
    ledger = believe(path)
    require_belief(path, ledger)
    path.write_text(VAULT + "\n// changed\n", encoding="utf-8")
    with pytest.raises(BeliefError, match="stale"):
        require_belief(path, ledger)


def test_ledger_roundtrips_through_json(tmp_path: Path):
    path = tmp_path / "V.sol"
    path.write_text(VAULT, encoding="utf-8")
    ledger = believe(path)
    restored = BeliefLedger.from_dict(json.loads(json.dumps(ledger.to_dict())))
    assert restored == ledger
    assert tree_digest(path) == ledger.digest


def test_pipeline_records_belief_first(tmp_path: Path):
    path = tmp_path / "V.sol"
    path.write_text(VAULT, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Vault",
        max_depth=2,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.belief["status"] == "TESTED"
    assert result.stages[0].stage == "belief"


def test_pipeline_require_belief_refuses_an_untested_target(tmp_path: Path):
    empty = tmp_path / "empty"
    empty.mkdir()
    result = run_source_pipeline(PipelineConfig(
        source_path=str(empty),
        require_belief=True,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "UNFALSIFIED"
    assert result.belief["status"] == "UNTESTED"


def test_cli_belief_and_check(tmp_path: Path):
    path = tmp_path / "V.sol"
    path.write_text(VAULT, encoding="utf-8")
    ledger_path = tmp_path / "ledger.json"
    run = _run("belief", str(path), "--out", str(ledger_path), "--json")
    assert run.returncode == 0
    payload = json.loads(run.stdout)
    assert payload["status"] == "TESTED"
    assert ledger_path.exists()

    assert _run("belief", str(path), "--check", str(ledger_path)).returncode == 0

    path.write_text(VAULT + "\n// changed\n", encoding="utf-8")
    assert _run("belief", str(path), "--check", str(ledger_path)).returncode == 2


def test_a_tree_under_a_build_path_still_binds_its_bytes(tmp_path):
    """Absolute path parts digested a tree under `build/` as the empty string."""
    from blackheart.belief.ledger import tree_digest

    under = tmp_path / "build" / "proj"
    under.mkdir(parents=True)
    (under / "main.go").write_text("package main\n", encoding="utf-8")
    digest = tree_digest(under)
    assert digest != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    (under / "main.go").write_text("package main // changed\n", encoding="utf-8")
    assert tree_digest(under) != digest, "the digest follows the bytes"


def test_an_empty_tree_is_refused_rather_than_digested(tmp_path):
    from blackheart.belief.ledger import tree_digest

    empty = tmp_path / "empty"
    empty.mkdir()
    try:
        tree_digest(empty)
    except ValueError as exc:
        assert "binds nothing" in str(exc)
    else:
        raise AssertionError("a digest of nothing must not be returned")
