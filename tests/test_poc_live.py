"""A source-model witness becomes a real Foundry PoC, not just a rendered string.

Marked ``slow`` and ``live``: it needs ``forge`` on the host. The ``poc-live``
CI job installs Foundry and runs it. On a host without forge the test skips --
unless ``BLACKHEART_REQUIRE_FORGE`` is set, in which case it fails, so a CI job
can never pass by skipping.
"""

from __future__ import annotations

import os

import pytest

from blackheart.engines.solidity.base import resolve_tool
from blackheart.models import AttackStep
from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.pocgen import execute_source_poc, render_source_poc
from blackheart.toolchain.enforce import self_test_record

pytestmark = [pytest.mark.slow, pytest.mark.live]

VAULT = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}

contract VaultGuarded {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external {
        require(msg.sender == owner);
        owner = newOwner;
    }

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}
"""


@pytest.fixture(scope="module")
def forge() -> str:
    resolved = resolve_tool("forge")
    if resolved is None:
        if os.environ.get("BLACKHEART_REQUIRE_FORGE"):
            pytest.fail("forge is required for this run but was not found on the host")
        pytest.skip("forge is not installed; the poc-live CI job installs it")
    return resolved.binary


def test_source_witness_runs_as_a_foundry_poc(tmp_path, forge):
    path = tmp_path / "Vault.sol"
    path.write_text(VAULT, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Vault",
        control_source=str(path),
        control_contract="VaultGuarded",
        max_depth=3,
        run_poc=True,
        poc_timeout=600,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    data = result.to_dict()

    assert result.status == "REPRODUCED", data
    assert result.poc.get("status") == "PASS", data
    assert "test_certificate_witness" in result.poc.get("output", ""), data
    assert '"status":"Success"' in result.poc.get("output", ""), data
    assert result.verification["independence"] == "INDEPENDENT_ENGINE", data
    assert result.verification["checks"]["independent_engine"]["passed"] is True
    assert result.verification["checks"]["control_integrity"]["passed"] is True

    # The same witness must be rejected by the guarded twin: the PoC discriminates.
    steps = [AttackStep(**s) for s in result.certificate["minimal_sequence"]]
    control = render_source_poc(
        {path.name: VAULT}, "VaultGuarded", path.name, steps, result.invariant_id)
    assert control.rendered, control.to_dict()
    outcome = execute_source_poc(
        control,
        compatibility=self_test_record(),
        target_component="VaultGuarded",
        repository="blackheart",
        timeout=600,
    )
    assert outcome.status == "FAIL", outcome.as_dict()
