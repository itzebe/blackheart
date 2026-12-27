"""A source-model witness becomes a real Foundry PoC, not just a rendered string.

Marked ``slow`` and ``live``: it needs ``forge`` on the host. The ``poc-live``
CI job installs Foundry and runs it. On a host without forge the test skips --
unless ``BLACKHEART_REQUIRE_FORGE`` is set, in which case it fails, so a CI job
can never pass by skipping.
"""

from __future__ import annotations

import os
from pathlib import Path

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
    output = result.poc.get("output", "")
    # Either renderer is a real run: the single-contract one names the test
    # ``test_certificate_witness``, the twin-aware one ``test_protocol_witness``
    # and adds the control test to the same file.
    assert ("test_certificate_witness" in output
            or "test_protocol_witness" in output), data
    assert '"status":"Success"' in output, data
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


ETHER_BANK = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ReentrantBank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
        totalDeposits -= amount;
    }

    receive() external payable {}
}

contract SafeReentrantBank {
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
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }

    receive() external payable {}
}
"""


def test_an_ether_reentry_witness_runs_and_the_control_rejects(tmp_path, forge):
    steps = [
        AttackStep(index=0, actor="attacker", action="deposit",
                   params={"__value__": 1}, target_contract="ReentrantBank"),
        AttackStep(index=1, actor="victim", action="deposit",
                   params={"__value__": 1}, target_contract="ReentrantBank"),
        AttackStep(index=2, actor="victim", action="withdraw",
                   params={"__reenter__": "ReentrantBank.withdraw"},
                   target_contract="ReentrantBank"),
    ]
    candidate = render_source_poc(
        {"Bank.sol": ETHER_BANK}, "ReentrantBank", "Bank.sol", steps,
        "ether:solvency:balanceOf")
    assert candidate.rendered, candidate.to_dict()
    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(),
        target_component="ReentrantBank", repository="blackheart", timeout=600)
    assert outcome.status == "PASS", outcome.as_dict()

    control_steps = [
        AttackStep(index=s.index, actor=s.actor, action=s.action,
                   params={**s.params,
                           **({"__reenter__": "SafeReentrantBank.withdraw"}
                              if "__reenter__" in s.params else {})},
                   target_contract=s.target_contract)
        for s in steps
    ]
    control = render_source_poc(
        {"Bank.sol": ETHER_BANK}, "SafeReentrantBank", "Bank.sol",
        control_steps, "ether:solvency:balanceOf")
    assert control.rendered, control.to_dict()
    rejected = execute_source_poc(
        control, compatibility=self_test_record(),
        target_component="SafeReentrantBank", repository="blackheart", timeout=600)
    assert rejected.status == "FAIL", rejected.as_dict()


ARRAY_QUEUE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract QueueV {
    struct Item { address owner; uint256 owed; }
    Item[] public items;

    function fund() external payable { items.push(Item(msg.sender, msg.value)); }

    function withdraw(uint256 i) external {
        (bool ok,) = msg.sender.call{value: items[i].owed}("");
        require(ok);
    }
}

contract QueueG {
    struct Item { address owner; uint256 owed; }
    Item[] public items;

    function fund() external payable { items.push(Item(msg.sender, msg.value)); }

    function withdraw(uint256 i) external {
        uint256 owed = items[i].owed;
        items[i].owed = 0;
        (bool ok,) = msg.sender.call{value: owed}("");
        require(ok);
    }
}
"""


def test_an_array_ledger_witness_runs_and_the_control_rejects(tmp_path, forge):
    """A pushed claim record is proven on a real EVM, not only in the model.

    The witness withdraws an index that the caller does not own and re-enters
    ``fund`` from the callback, so it needs both the array read and the
    cross-operation re-entry the renderer used to refuse.
    """
    path = tmp_path / "Queue.sol"
    path.write_text(ARRAY_QUEUE, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="QueueV",
        control_source=str(path),
        control_contract="QueueG",
        max_depth=2,
        run_poc=True,
        poc_timeout=600,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    data = result.to_dict()
    assert result.status == "REPRODUCED", data
    assert result.invariant_id.endswith("ether:solvency:items"), data
    assert result.poc.get("status") == "PASS", data
    assert "test_certificate_witness" in result.poc.get("output", ""), data
    assert result.verification["independence"] == "INDEPENDENT_ENGINE", data
    assert result.verification["checks"]["control_integrity"]["passed"] is True


SHARE_VAULTS = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// The ERC4626 inflation shape: an asset total seeded far above the share
// supply, so a 1-wei deposit rounds to zero shares and keeps the assets.
contract ShareVault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets = 1000;

    function deposit(uint256 assets) external {
        uint256 s = totalShares == 0 ? assets : assets * totalShares / totalAssets;
        shares[msg.sender] += s;
        totalShares += s;
        totalAssets += assets;
    }
}

contract ShareVaultGuarded {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets = 1000;

    function deposit(uint256 assets) external {
        uint256 s = totalShares == 0 ? assets : assets * totalShares / totalAssets;
        require(s > 0, "zero shares");
        shares[msg.sender] += s;
        totalShares += s;
        totalAssets += assets;
    }
}
"""


def test_a_round_trip_witness_runs_and_the_guarded_twin_rejects_it(forge):
    """The share-issuance class reaches a real forge run, control included."""
    steps = [
        AttackStep(index=0, actor="attacker", action="deposit",
                   params={"assets": 1}, target_contract="ShareVault"),
        AttackStep(index=1, actor="attacker", action="deposit",
                   params={"assets": 1}, target_contract="ShareVault"),
    ]
    candidate = render_source_poc(
        {"Vault.sol": SHARE_VAULTS}, "ShareVault", "Vault.sol", steps,
        "round-trip:share-issuance", control_name="ShareVaultGuarded")
    assert candidate.rendered, candidate.to_dict()
    assert candidate.control_test_name == "test_control_rejects"
    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(),
        target_component="ShareVault", repository="blackheart", timeout=600)
    assert outcome.status == "PASS", outcome.as_dict()
    # The control runs in the same file and must reject the witness.
    assert outcome.control is not None, outcome.as_dict()
    assert outcome.control.status == "FAIL", outcome.control.as_dict()


def test_a_real_pair_binds_to_a_control_and_the_twin_rejects(tmp_path, forge):
    """The full pipeline on a real 0.8 pair reaches level 4 -- ``REPRODUCED``
    with a Foundry PoC that PASSes, the guarded twin rejecting the same
    sequence (``poc-control FAIL``), and a *distinct* verifier engine
    (``INDEPENDENT_ENGINE``). This is the bound + independently-reproduced
    rung, measured end to end on a compiled pair, not asserted."""
    repo = Path(__file__).resolve().parent.parent
    source = (repo / "harnesses/solvency/src/Solvency.sol").read_text(
        encoding="utf-8")
    path = tmp_path / "Solvency.sol"
    path.write_text(source, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="VulnerableBank",
        control_source=str(path),
        control_contract="SafeBank",
        max_depth=4,
        run_poc=True,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
        require_independent_engine=True,
    ))
    data = result.to_dict()
    assert result.status == "REPRODUCED", data
    assert result.poc.get("status") == "PASS", data
    assert result.poc_control.get("status") == "FAIL", data
    assert result.verification["independence"] == "INDEPENDENT_ENGINE", data
    assert result.verification["checks"]["independent_engine"]["passed"] is True
    assert result.verification["checks"]["control_integrity"]["passed"] is True



def test_a_derived_control_with_scope_is_independently_verified(tmp_path, forge):
    """The whole chain with the operator's scope declaration reaches the
    ``INDEPENDENTLY_VERIFIED`` disposition: a proven patch is rendered into a
    guarded twin from the target's own source, the witness PASSes on the target
    and the twin rejects it, and the distinct Foundry engine re-runs it."""
    repo = Path(__file__).resolve().parent.parent
    source = repo / "benchmarks/historical/vendor/rubixi-2016-constructor"
    if not source.is_dir():
        pytest.skip("the pinned rubixi source is not vendored")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(source),
        contract_name="Rubixi",
        patch=True,
        derive_control=True,
        run_poc=True,
        max_depth=4,
        in_scope=True,
        scope_reference="benchmark:rubixi:local-source",
        authorization_gate_passed=True,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    data = result.to_dict()
    assert result.patch.get("status") == "PROVEN", data
    assert result.poc.get("status") == "PASS", data
    assert result.poc_control.get("status") == "FAIL", data
    assert result.verification["disposition"] == "INDEPENDENTLY_VERIFIED", data
    assert result.status == "VERIFIED", data


def test_forge_remediate_verifies_its_patch_on_a_real_evm(tmp_path, forge):
    """The remediate stage's execution layer: the target reproduces and the
    *derived* patched control rejects, on a real forge run."""
    from blackheart.forge import remediate

    path = tmp_path / "Vault.sol"
    path.write_text(VAULT, encoding="utf-8")
    result = remediate(
        str(path), contract="Vault", depth=3, max_sequences=200_000,
        compatibility=self_test_record(), repository="blackheart", poc=True)
    data = result.to_dict()
    assert result.status == "PROVEN", data
    assert result.patch_status == "VERIFIED_PATCH", data
    assert result.poc["status"] == "PASS", data
    assert result.poc_control["status"] == "FAIL", data


def test_forge_remediate_verifies_a_protocol_patch_on_a_real_evm(forge):
    """The composed-target PoC: a multi-contract witness and the derived
    control both deploy and run for real. The contract-typed constructor
    argument is inferred from the deployed token, not invented."""
    from blackheart.forge import remediate

    solvency = Path(__file__).parent / "fixtures" / "solvency"
    result = remediate(
        str(solvency), contract="VulnerableBank", protocol=True, depth=4,
        max_sequences=1_000_000, compatibility=self_test_record(),
        repository="blackheart", poc=True, poc_timeout=600)
    data = result.to_dict()
    assert result.status == "PROVEN", data
    assert result.patch_status == "VERIFIED_PATCH", data
    assert result.poc["status"] == "PASS", data
    assert result.poc_control["status"] == "FAIL", data
