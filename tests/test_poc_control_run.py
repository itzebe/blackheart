"""The guarded twin must be *executed*, in both source paths.

A rendered control test that is never run is not evidence. The protocol path ran
it from the start; the single-contract path rendered it and stopped, and a twin
supplied as its own file was not even in the PoC's source map. Either way the
record carried no control run, so an independent reviewer could only reject a
finding that was in fact specific to the vulnerable target.

The runner is injected, because the boundary under test is the pipeline's
decision to run the control and record it -- not forge itself (which
``tests/test_poc_live.py`` exercises for real).
"""

from __future__ import annotations

import json
import subprocess

from blackheart.pipeline import PipelineConfig, run_source_pipeline

VULNERABLE = """
contract LeakyBank {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external { owner = newOwner; }
}
"""

GUARDED = """
contract SafeBank {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external {
        require(msg.sender == owner, "only owner");
        owner = newOwner;
    }
}
"""


def _forge_json(test_name: str, status: str, reason: str = "") -> str:
    return json.dumps({
        "test/Poc.t.sol:BlackheartProtocolTest": {
            "test_results": {
                f"{test_name}()": {"status": status, "reason": reason or None,
                                   "logs": []},
            },
            "warnings": [],
        },
    })


def _fake_runner(calls: list[str]):
    """The target's witness holds; the guarded twin rejects it."""

    def run(command: list[str], project_dir: str, timeout: int) -> subprocess.CompletedProcess:
        name = command[command.index("--match-test") + 1]
        calls.append(name)
        if name == "test_control_rejects":
            body = _forge_json(name, "Failure", "only owner")
        else:
            body = _forge_json(name, "Success")
        return subprocess.CompletedProcess(command, 0, stdout=body, stderr="")

    return run


def _pair(tmp_path):
    target = tmp_path / "LeakyBank.sol"
    target.write_text(VULNERABLE, encoding="utf-8")
    control = tmp_path / "SafeBank.sol"
    control.write_text(GUARDED, encoding="utf-8")
    return target, control


def _config(tmp_path, target, control, **overrides) -> PipelineConfig:
    run_poc = overrides.pop("run_poc", True)
    return PipelineConfig(
        source_path=str(target), contract_name="LeakyBank",
        control_source=str(control), control_contract="SafeBank",
        max_depth=3, run_poc=run_poc, write_finding=False,
        evidence_root=str(tmp_path / "evidence"), **overrides,
    )


def test_the_single_contract_path_executes_the_guarded_twin(tmp_path):
    target, control = _pair(tmp_path)
    calls: list[str] = []
    result = run_source_pipeline(_config(
        tmp_path, target, control, protocol=False, poc_runner=_fake_runner(calls)))
    assert calls[-1] == "test_control_rejects" and len(calls) == 2, calls
    assert (result.poc or {}).get("status") == "PASS"
    assert (result.poc_control or {}).get("status") == "FAIL"
    assert "poc-control" in {s.stage for s in result.stages}
    assert result.to_dict()["poc_control"]["status"] == "FAIL"


def test_the_protocol_path_executes_the_guarded_twin(tmp_path):
    target, control = _pair(tmp_path)
    calls: list[str] = []
    result = run_source_pipeline(_config(
        tmp_path, target, control, protocol=True, poc_runner=_fake_runner(calls)))
    assert calls[-1] == "test_control_rejects" and len(calls) == 2, calls
    assert (result.poc_control or {}).get("status") == "FAIL"


def test_a_twin_in_its_own_file_reaches_the_rendered_control(tmp_path):
    """The control is rendered from the twin's file, not dropped as unknown."""
    target, control = _pair(tmp_path)
    calls: list[str] = []
    result = run_source_pipeline(_config(
        tmp_path, target, control, poc_runner=_fake_runner(calls)))
    assert "test_control_rejects" in calls
    assert (result.poc_control or {}).get("status") == "FAIL"


def test_no_twin_means_no_control_run_and_the_gap_is_stated(tmp_path):
    """Without a twin nothing is invented: the record says the control is absent."""
    target, _ = _pair(tmp_path)
    calls: list[str] = []
    result = run_source_pipeline(PipelineConfig(
        source_path=str(target), contract_name="LeakyBank", max_depth=3,
        run_poc=True, write_finding=False, auto_control=False,
        evidence_root=str(tmp_path / "evidence"), poc_runner=_fake_runner(calls)))
    assert calls == ["test_certificate_witness"], calls
    assert result.poc_control == {}
    assert "poc-control" not in {s.stage for s in result.stages}


CORPUS = '''
contract VulnerableBank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
        totalDeposits -= amount;
    }

    receive() external payable {}
}

contract SafeBank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balanceOf[msg.sender] = 0;
        totalDeposits -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }

    receive() external payable {}
}
'''


def test_an_auto_discovered_twin_in_the_same_file_runs_as_the_control(tmp_path):
    """The DAO shape: a re-entrant witness and a twin discovered in the same file.

    ``render_protocol_poc`` delegates ``ether:solvency`` to the single-contract
    renderer; that delegation dropped the control name, so the twin was named in
    the record but never executed and the reviewer could only reject the finding.
    """
    source = tmp_path / "Bank.sol"
    source.write_text(CORPUS, encoding="utf-8")
    calls: list[str] = []
    result = run_source_pipeline(PipelineConfig(
        source_path=str(source), contract_name="VulnerableBank", max_depth=3,
        run_poc=True, write_finding=False,
        evidence_root=str(tmp_path / "evidence"), poc_runner=_fake_runner(calls)))
    assert "test_control_rejects" in calls, calls
    assert (result.poc_control or {}).get("status") == "FAIL"
    assert (result.auto_control or {}).get("contract") == "SafeBank"


def test_a_passing_poc_is_the_distinct_engine_that_verifies(tmp_path):
    """A Foundry PoC that passes on the target and fails on the derived control
    is a distinct engine from the declarative model, so the witness is
    INDEPENDENTLY_VERIFIED once the asset is declared in scope."""
    target, control = _pair(tmp_path)
    calls: list[str] = []
    result = run_source_pipeline(_config(
        tmp_path, target, control, protocol=False, run_poc=True,
        in_scope=True, authorization_gate_passed=True,
        poc_runner=_fake_runner(calls)))
    assert result.status == "VERIFIED", result.to_dict()
    assert result.verification["disposition"] == "INDEPENDENTLY_VERIFIED"
    assert result.verification["independence"] == "INDEPENDENT_ENGINE"
    assert result.verification["checks"]["independent_engine"]["passed"] is True


def test_a_model_only_run_stays_reproduced_even_in_scope(tmp_path):
    """Without a distinct engine a fresh same-model re-run is a re-run, not a
    verification: the honest ceiling is REPRODUCED, never INDEPENDENTLY_VERIFIED,
    even when the control discriminates and the asset is declared in scope."""
    target, control = _pair(tmp_path)
    result = run_source_pipeline(_config(
        tmp_path, target, control, protocol=False, run_poc=False,
        in_scope=True, authorization_gate_passed=True))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.verification["disposition"] == "REPRODUCED"
    assert result.verification["independence"] == "UNRECORDED"
    assert result.verification["checks"]["independent_engine"]["passed"] is None
