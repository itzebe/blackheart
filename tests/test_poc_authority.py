"""A local target's PoC inherits the installed execution authority.

The model gate already runs under the authority; the PoC gate must too, or a
local target (repository ``local:...``) can satisfy one and not the other.
"""

from __future__ import annotations

import json
import subprocess

from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.toolchain.enforce import self_test_authority

VAULT = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external { owner = newOwner; }

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}
"""


def _fake_runner(cmd, cwd, timeout):
    payload = {"test/Poc.t.sol:BlackheartCertificateTest": {
        "passed": ["test_certificate_witness()"]}}
    return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")


def test_local_target_reaches_the_poc_stage_under_the_authority(tmp_path) -> None:
    path = tmp_path / "Vault.sol"
    path.write_text(VAULT, encoding="utf-8")
    config = PipelineConfig(source_path=str(path), run_poc=True)
    config.poc_runner = _fake_runner
    with self_test_authority("poc-authority-test"):
        result = run_source_pipeline(config)
    poc_stage = [s for s in result.stages if s.stage == "poc"]
    assert poc_stage, "the poc stage must be reached"
    assert result.poc.get("status") == "PASS", result.poc
