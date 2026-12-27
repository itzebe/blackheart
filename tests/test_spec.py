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


def test_a_directory_is_mined_and_validated_rather_than_crashing():
    """``--source`` accepts a tree for mine/validate; audit still needs a file.

    The regression: ``spec`` read the path as a file before dispatching, so a
    directory raised ``IsADirectoryError`` with a traceback (exit 1) instead of
    a result or a named refusal.
    """
    tree = SOLVENCY.parent
    for action in ("mine", "validate"):
        out = subprocess.run(
            [sys.executable, "-m", "blackheart", "spec", action,
             "--source", str(tree)],
            cwd=ROOT, capture_output=True, text=True)
        assert out.returncode == 0, out.stderr
        assert "IsADirectoryError" not in out.stderr
        assert "claim(s) over" in out.stdout
    audit = subprocess.run(
        [sys.executable, "-m", "blackheart", "spec", "audit",
         "--source", str(tree)],
        cwd=ROOT, capture_output=True, text=True)
    assert audit.returncode == 2
    assert "must be a file" in audit.stderr


def test_audit_by_registered_target_does_not_need_a_source_file():
    """``spec audit --target`` used to crash: ``Path(None)`` was built first."""
    out = subprocess.run(
        [sys.executable, "-m", "blackheart", "spec", "audit",
         "--target", "vulnerable", "--inv", "no-material-victim-loss"],
        cwd=ROOT, capture_output=True, text=True)
    assert "Traceback" not in out.stderr
    assert out.returncode in (0, 2)
    assert "MUTATION_BLIND" in out.stdout or "SOUND" in out.stdout
    missing = subprocess.run(
        [sys.executable, "-m", "blackheart", "spec", "audit"],
        cwd=ROOT, capture_output=True, text=True)
    assert missing.returncode == 2
    assert "--source is required" in missing.stderr
def test_spec_mine_reads_a_tree_not_only_a_file(tmp_path, capsys):
    """`--source DIR` is the natural input; it used to raise IsADirectoryError."""
    from blackheart.cli import main

    src = tmp_path / "src"
    src.mkdir()
    (src / "A.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract A { uint256 public total;"
        " function add(uint256 x) external { total += x; } }\n", encoding="utf-8")
    (src / "B.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract B { mapping(address=>uint256) public balances;"
        " uint256 public total;"
        " function deposit() external payable { balances[msg.sender] += msg.value; total += msg.value; } }\n",
        encoding="utf-8")
    assert main(["spec", "mine", "--source", str(src)]) == 0
    out = capsys.readouterr().out
    assert "claim(s)" in out and "A.add" in out and "B.deposit" in out
