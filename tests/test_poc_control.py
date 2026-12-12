"""The PoC must prove the witness is specific: it passes on the target and fails
on the guarded twin.

Three defects were found by running the unaided path end to end on a two-contract
tree and are pinned here:

* the protocol renderer asserted on ``next(iter(concrete))`` -- whichever
  contract came first in the file -- not on the contract the witness calls, so a
  sound sibling made the witness test FAIL;
* the single-contract source path rendered the PoC without the guarded twin it
  had just discovered, so "the test passes" was never checked against a control;
* ``execute_source_poc`` ran one test name, so a rendered control was never
  executed.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from blackheart.ingest.solidity import scan_source
from blackheart.models import AttackStep
from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.pocgen import render_protocol_poc
from blackheart.symbolic.poc_runner import resolve_tool

TWO_BANKS = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract SafeBank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
}
contract LeakyBank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        totalSupply -= amount;
    }
}
"""

SHARED_BUG = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Target {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        totalSupply -= amount;
    }
}
contract VulnerableTwin {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    event Moved(address indexed who, uint256 amount);
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        totalSupply -= amount;
        emit Moved(msg.sender, amount);
    }
}
"""


def _steps(contract: str) -> list[AttackStep]:
    return [
        AttackStep(index=0, actor="attacker", action="deposit",
                   params={"amount": 1}, target_contract=contract),
        AttackStep(index=1, actor="attacker", action="withdraw",
                   params={"amount": 1}, target_contract=contract),
    ]


def _surfaces(text: str):
    return {c.name: c for c in scan_source(text, "Tree.sol")}


def test_the_assertion_reads_the_contract_the_witness_calls():
    files = {"Tree.sol": TWO_BANKS}
    surfaces = _surfaces(TWO_BANKS)
    candidate = render_protocol_poc(
        files, surfaces, _steps("LeakyBank"),
        "conservation:balanceOf-totalSupply", control_name="SafeBank")
    assert candidate.rendered, candidate.reason
    witness = candidate.solidity.split("function test_control_rejects")[0]
    assert "leakyBank.balanceOf(attacker)" in witness
    assert "safeBank.balanceOf(attacker)" not in witness


def test_the_control_runs_the_same_attack_on_the_twin():
    files = {"Tree.sol": TWO_BANKS}
    surfaces = _surfaces(TWO_BANKS)
    candidate = render_protocol_poc(
        files, surfaces, _steps("LeakyBank"),
        "conservation:balanceOf-totalSupply", control_name="SafeBank")
    assert candidate.control_test_name == "test_control_rejects"
    control = candidate.solidity.split("function test_control_rejects")[1]
    assert "safeBank.deposit(1)" in control
    assert "safeBank.withdraw(1)" in control
    assert "safeBank.balanceOf(attacker)" in control


def test_a_missing_forge_is_blocked_not_skipped(tmp_path, monkeypatch):
    from blackheart.pocgen import execute_source_poc
    from blackheart.toolchain.enforce import self_test_record

    path = tmp_path / "Tree.sol"
    path.write_text(TWO_BANKS)
    surfaces = _surfaces(TWO_BANKS)
    candidate = render_protocol_poc(
        {"Tree.sol": TWO_BANKS}, surfaces, _steps("LeakyBank"),
        "conservation:balanceOf-totalSupply", control_name="SafeBank")
    monkeypatch.setattr("blackheart.symbolic.poc_runner.resolve_tool",
                        lambda name: None)
    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(),
        target_component="ingest:LeakyBank", repository="blackheart")
    assert outcome.status == "BLOCKED"
    assert "forge is not installed" in outcome.detail


def _fake_runner(passing: set[str]):
    """A forge stand-in: ``passing`` names the tests whose assertion holds."""
    def runner(cmd, cwd, timeout):
        test_name = cmd[cmd.index("--match-test") + 1]
        bucket = "passed" if test_name in passing else "failed"
        payload = {"test/Poc.t.sol:T": {bucket: [f"{test_name}()"]}}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
    return runner


def test_a_passing_control_is_control_also_vulnerable():
    from blackheart.pocgen import execute_source_poc
    from blackheart.toolchain.enforce import self_test_record

    surfaces = _surfaces(SHARED_BUG)
    candidate = render_protocol_poc(
        {"Tree.sol": SHARED_BUG}, surfaces, _steps("Target"),
        "conservation:balanceOf-totalSupply", control_name="VulnerableTwin")
    assert candidate.rendered, candidate.reason
    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(),
        target_component="ingest:Target", repository="blackheart",
        runner=_fake_runner({"test_protocol_witness", "test_control_rejects"}))
    assert outcome.status == "CONTROL_ALSO_VULNERABLE"
    assert "not specific" in outcome.detail


def test_a_control_that_rejects_keeps_the_pass():
    from blackheart.pocgen import execute_source_poc
    from blackheart.toolchain.enforce import self_test_record

    surfaces = _surfaces(TWO_BANKS)
    candidate = render_protocol_poc(
        {"Tree.sol": TWO_BANKS}, surfaces, _steps("LeakyBank"),
        "conservation:balanceOf-totalSupply", control_name="SafeBank")
    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(),
        target_component="ingest:LeakyBank", repository="blackheart",
        runner=_fake_runner({"test_protocol_witness"}))
    assert outcome.status == "PASS"
    assert "guarded twin rejected it" in outcome.detail


@pytest.mark.skipif(resolve_tool("forge") is None,
                    reason="forge is not installed; the live PoC is BLOCKED")
def test_the_unaided_pipeline_runs_a_poc_that_fails_on_the_twin(tmp_path):
    path = tmp_path / "Tree.sol"
    path.write_text(TWO_BANKS)
    result = run_source_pipeline(PipelineConfig(source_path=str(path), run_poc=True))
    assert result.status == "REPRODUCED", result.reasons
    assert result.poc["status"] == "PASS", result.poc
    assert "guarded twin rejected it" in result.poc["detail"]
    assert result.finding_status == "STRONGLY_SUPPORTED"


@pytest.mark.skipif(resolve_tool("forge") is None,
                    reason="forge is not installed; the live PoC is BLOCKED")
def test_a_shared_bug_twin_refuses_the_finding(tmp_path):
    path = tmp_path / "Tree.sol"
    path.write_text(SHARED_BUG)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Target", run_poc=True,
        control_source=str(path), control_contract="VulnerableTwin"))
    assert result.poc["status"] == "CONTROL_ALSO_VULNERABLE", result.poc
    assert result.verification.get("disposition") == "REJECTED"
    assert not result.finding_id
