"""Mined claims and the mutation audit that keeps them honest.

Two rules: a text claim the mutation set cannot disturb is reported as
*unevaluated*, never as validated; and the behavioural part is a real mutation
audit -- a mutant the invariant set does not catch is a warning about the oracle,
not a bug in the target.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from blackheart.spec import mine, mutations, unevaluated, validate

ROOT = Path(__file__).resolve().parent.parent
SOLVENCY = ROOT / "tests" / "fixtures" / "solvency" / "Solvency.sol"

SOURCE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Token {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;
    address public owner;

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        totalSupply += 0;
        return true;
    }

    function transferOwnership(address next) external {
        require(msg.sender == owner, "owner only");
        owner = next;
    }
}
"""


def test_a_guard_is_mined_with_its_condition():
    claims = mine(SOURCE).claims
    guards = [c for c in claims if c.kind == "guard"]
    assert any("balanceOf[msg.sender] >= amount" == c.text for c in guards)


def test_an_owner_check_is_mined_as_authorization():
    claims = mine(SOURCE).claims
    assert any(c.kind == "authorization" and "owner" in c.text for c in claims)


def test_a_standard_is_claimed_by_shape_not_by_name():
    claims = mine(SOURCE).claims
    standards = [c for c in claims if c.kind == "standard"]
    assert any("ERC-20" in c.text for c in standards)
    assert any("Ownable" in c.text for c in standards)


def test_conservation_is_mined_where_an_accounting_quantity_is_written():
    claims = mine(SOURCE).claims
    assert any(c.kind == "conservation" for c in claims)


def test_mutations_exist_for_the_claim_kinds_they_disturb():
    names = {m.name for m in mutations(SOURCE)}
    assert "drop-first-guard" in names
    assert "rename-transfer" in names


def test_a_claim_no_mutation_disturbs_is_unevaluated_not_validated():
    un = unevaluated(SOURCE)
    assert un, "the authorization guard is untouched by these mutations"
    assert any(c.kind == "authorization" for c in un)


def test_validate_audits_the_derived_invariants_and_catches_a_mutation():
    result = validate(SOLVENCY.read_text(encoding="utf-8"), path=str(SOLVENCY))
    caught = [row for row in result.audit if row["status"] == "CAUGHT"]
    assert caught, result.as_dict()["audit"]
    assert any("conservation" in row["invariant"] for row in caught)
    assert result.source_digest


def test_validate_names_a_target_it_cannot_derive():
    result = validate("contract Interface { function f() external; }")
    assert result.audit and result.audit[0]["status"] in ("NO_TARGET", "ERROR")


def test_the_cli_runs_the_audit_and_exits_zero():
    out = subprocess.run(
        [sys.executable, "-m", "blackheart", "spec", "validate",
         "--source", str(SOLVENCY)],
        cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "CAUGHT" in out.stdout
