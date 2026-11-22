"""A certificate witness becomes a source-level Foundry test, or says why not."""

from __future__ import annotations

import json
import subprocess

from blackheart.models import AttackStep
from blackheart.pocgen import execute_source_poc, render_source_poc
from blackheart.toolchain.enforce import self_test_record

SOURCE = """
contract Vault {
    mapping(address => uint) public balance;
    uint public totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
"""

STEPS = [AttackStep(index=0, actor="attacker", action="mint",
                    params={"amount": 1}, target_contract="Vault")]


def test_a_conservation_witness_renders_a_real_contract_call():
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  STEPS, "conservation:balance-totalSupply")
    assert candidate.rendered
    assert 'import {Vault} from "../src/Vault.sol";' in candidate.solidity
    assert "vm.prank(attacker);" in candidate.solidity
    assert "target.mint(1);" in candidate.solidity
    assert "target.balance(attacker)" in candidate.solidity
    assert "target.totalSupply()" in candidate.solidity
    assert "require(observed != target.totalSupply()" in candidate.solidity


def test_an_invariant_without_a_public_getter_assertion_is_unsupported():
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  STEPS, "authorization:owner")
    assert candidate.status == "UNSUPPORTED"
    assert not candidate.rendered
    assert "conservation" in candidate.reason


def test_a_rendered_candidate_runs_under_the_gate():
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  STEPS, "conservation:balance-totalSupply")

    def runner(cmd, cwd, timeout):
        payload = {"test/Poc.t.sol:BlackheartCertificateTest": {
            "passed": ["test_certificate_witness()"],
        }}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(), target_component="ingest:Vault",
        repository="blackheart", runner=runner,
    )
    assert outcome.status == "PASS"
    assert outcome.test_name == "test_certificate_witness"


def test_without_a_record_the_poc_is_blocked_and_nothing_runs():
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  STEPS, "conservation:balance-totalSupply")
    calls = []

    def runner(cmd, cwd, timeout):
        calls.append(cmd)
        raise AssertionError("blocked PoC must not invoke forge")

    outcome = execute_source_poc(
        candidate, compatibility=None, target_component="ingest:Vault",
        repository="blackheart", runner=runner,
    )
    assert outcome.status == "BLOCKED"
    assert calls == []


def test_arguments_keep_declaration_order_not_alphabetical_order():
    step = AttackStep(index=0, actor="attacker", action="transfer",
                      params={"to": "victim", "amount": 7}, target_contract="Vault")
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "src/Vault.sol",
                                  [step], "conservation:balance-totalSupply")
    assert candidate.rendered
    assert "target.transfer(victim, 7);" in candidate.solidity
    assert 'from "../src/Vault.sol"' in candidate.solidity


def test_an_unknown_actor_is_unsupported_not_silently_the_victim():
    step = AttackStep(index=0, actor="admin", action="mint", params={"amount": 1})
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  [step], "conservation:balance-totalSupply")
    assert candidate.status == "UNSUPPORTED"
    assert "actor" in candidate.reason
