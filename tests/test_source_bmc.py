"""The source bridge: solve a deep conservation break, then replay it concretely.

A symbolic witness is accepted only after it breaks the concrete target's own
predicate on the replayed sequence, so an approximate relation can only miss.
"""

from __future__ import annotations

import json
import subprocess
import sys

from blackheart.assurance.source_bmc import (
    SAT,
    escalate,
    symbolic_invariants,
)
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

SRC = """
pragma solidity ^0.8.0;
contract DeepMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public epochs;
    function tick() external { epochs += 1; }
    function grant() external {
        require(epochs >= 12);
        balances[msg.sender] += 5;
    }
}
contract SafeMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public epochs;
    function tick() external { epochs += 1; }
    function grant() external {
        require(epochs >= 6);
        balances[msg.sender] += 5;
        totalSupply += 5;
    }
}
"""


def _target(name: str):
    contract = next(c for c in scan_source(SRC, "DeepMint.sol") if c.name == name)
    target, _report = synthesize(contract)
    return target


def test_the_bridge_expresses_the_conservation_invariant():
    target = _target("DeepMint")
    ids = [inv_id for inv_id, _expr in symbolic_invariants(target)]
    assert "conservation:balances-totalSupply" in ids


def test_depth_six_cannot_reach_a_thirteen_step_break():
    result = escalate(_target("DeepMint"), depth=6)
    assert not result.found
    assert result.verdict != SAT


def test_depth_thirteen_solves_and_replays_the_break():
    result = escalate(_target("DeepMint"), depth=13)
    assert result.found, result.line()
    assert result.verdict == SAT and result.replayed
    assert result.invariant_id == "conservation:balances-totalSupply"
    steps = result.witness["steps"]
    assert len(steps) == 13, steps
    assert steps[-1]["action"] == "grant"
    assert sum(1 for s in steps if s["action"] == "tick") == 12


def test_the_guarded_twin_does_not_replay_a_break():
    result = escalate(_target("SafeMint"), depth=7)
    assert not result.found, result.line()


def _cli(tmp_path, contract, depth):
    (tmp_path / "DeepMint.sol").write_text(SRC, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "bmc",
         "--source", str(tmp_path), "--contract", contract,
         "--depth", str(depth), "--json"],
        capture_output=True, text=True, timeout=240)


def test_the_cli_solves_a_source_tree_end_to_end(tmp_path):
    proc = _cli(tmp_path, "DeepMint", 13)
    assert proc.returncode == 0, proc.stderr[-500:]
    payload = json.loads(proc.stdout)
    assert payload["verdict"] == "SAT" and payload["replayed"] is True
    assert payload["invariant_id"] == "conservation:balances-totalSupply"


def test_the_cli_exits_two_at_the_shallow_depth(tmp_path):
    proc = _cli(tmp_path, "DeepMint", 6)
    assert proc.returncode == 2, (proc.returncode, proc.stderr[-300:])
    payload = json.loads(proc.stdout)
    assert payload["verdict"] != "SAT"


class _Truncated:
    """A certificate-shaped object that says the enumeration stopped early."""

    truncated_reason = "sequence budget reached at depth 6"
    complete_to_depth = 6
    complete_for_all_depths = False
    broke = False
    violations: list = []


def test_the_pipeline_escalates_a_truncated_search_to_the_symbolic_solver():
    """A deep witness is solved from `pipeline`, not only from `assure bmc`."""
    from blackheart.pipeline import PipelineConfig, PipelineResult, _bmc_escalation

    result = PipelineResult(address="", chain_id=0)
    config = PipelineConfig(max_depth=6)
    cert = _bmc_escalation(result, _target("DeepMint"), config, _Truncated())
    assert cert is not None, result.bmc
    assert result.bmc["verdict"] == "SAT"
    violation = cert.violations[0]
    assert violation["invariant_id"] == "conservation:balances-totalSupply"
    assert len(violation["minimal_sequence"]) == 13
    assert violation["minimal_sequence"][-1]["action"] == "grant"


def test_the_pipeline_does_not_escalate_a_complete_certificate():
    """A complete certificate needs no solver, so the stage never runs."""
    from blackheart.pipeline import PipelineConfig, PipelineResult, _bmc_escalation

    class _Complete:
        truncated_reason = ""
        complete_to_depth = 6
        complete_for_all_depths = True
        broke = False
        violations: list = []

    result = PipelineResult(address="", chain_id=0)
    assert _bmc_escalation(result, _target("DeepMint"), PipelineConfig(max_depth=6),
                           _Complete()) is None
    assert result.bmc == {}
