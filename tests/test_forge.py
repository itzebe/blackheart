"""The local strengths of the frontier security models, composed from tested modules.

A context is a lead, not a finding; a review is a witness or a residual, never a
clean target; a remediation is a model patch proven against the same witness, not
a fix that was applied; a fusion rank is prioritisation metadata, never
eligibility.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from blackheart.forge import build_context, fuse, remediate, review
from blackheart.product import grouped_names
from blackheart.toolchain.enforce import self_test_record

SOLVENCY = Path(__file__).resolve().parent / "fixtures" / "solvency"

VAULT = """\
pragma solidity 0.8.20;
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    function setOwner(address who) external { owner = who; }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
    function guardedWithdraw(uint256 amount) external onlyOwner {
        payable(msg.sender).transfer(amount);
    }
    modifier onlyOwner() { require(msg.sender == owner); _; }
}
"""


def _tree(tmp_path: Path, name: str = "Vault.sol") -> Path:
    (tmp_path / name).write_text(VAULT, encoding="utf-8")
    return tmp_path


def test_the_context_names_every_entry_point_guard_and_sink(tmp_path: Path) -> None:
    context = build_context(_tree(tmp_path))
    vault = next(item for item in context.contracts if item.name == "Vault")
    entries = {entry["name"]: entry for entry in vault.entry_points}
    assert {"setOwner", "withdraw", "guardedWithdraw"} <= set(entries)
    withdraw = entries["withdraw"]
    assert withdraw["guards"] == []
    assert any(sink["kind"] == "transfer" for sink in withdraw["sinks"])
    guarded = entries["guardedWithdraw"]
    assert "onlyOwner" in guarded["guards"]
    payload = context.to_dict()
    assert payload["counts"]["contracts"] == 1
    assert payload["counts"]["value_sinks"] >= 2
    assert json.loads(json.dumps(payload))["contracts"][0]["name"] == "Vault"


def test_the_context_derives_the_protocol_invariant_a_local_model_cannot() -> None:
    context = build_context(SOLVENCY, protocol=True)
    assert "VulnerableBank:solvency:balanceOf-SolvencyToken" in context.protocol_invariants
    rendered = context.render()
    assert "## Protocol invariants" in rendered
    assert "transfer" in rendered


def _git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    source = """\
pragma solidity 0.8.20;
contract Bank {
    mapping(address => uint256) public balanceOf;
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send");
    }
    receive() external payable {}
}
"""
    (repo / "Bank.sol").write_text(source, encoding="utf-8")
    for command in (
        ["git", "init", "-q"],
        ["git", "add", "."],
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=T",
         "commit", "-qm", "one"],
    ):
        subprocess.run(command, cwd=repo, check=True)
    (repo / "Bank.sol").write_text(
        source.replace("amount);", "amount + 1);"), encoding="utf-8")
    for command in (
        ["git", "add", "."],
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=T",
         "commit", "-qm", "two"],
    ):
        subprocess.run(command, cwd=repo, check=True)
    return repo


def test_a_review_names_the_change_and_returns_a_verdict(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)
    report = review(str(repo), since="HEAD~1", depth=2, certify_budget=10_000)
    assert "Bank.sol" in report.changed_files
    assert report.status
    assert "Bank.sol" in report.render()


def test_remediate_renders_the_guard_an_authorization_witness_implies(
        tmp_path: Path) -> None:
    (tmp_path / "Access.sol").write_text(
        "pragma solidity 0.8.20;\n"
        "contract Access {\n"
        "    address public owner;\n"
        "    function setOwner(address who) external { owner = who; }\n"
        "}\n", encoding="utf-8")
    result = remediate(
        str(tmp_path), contract="Access", depth=2, max_sequences=10_000,
        compatibility=self_test_record(), repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.operation == "setOwner"
    assert 'require(msg.sender == owner, "blackheart control");' in result.diff


def test_remediate_places_the_debit_before_the_payout_not_before_the_guard() -> None:
    result = remediate(
        str(SOLVENCY), contract="VulnerableBank", depth=4,
        max_sequences=1_000_000, protocol=True,
        compatibility=self_test_record(), repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.strategy == "debit-before-payout"
    assert result.condition == "balanceOf[msg.sender] = 0"
    # A debit at the top of the body would run before the guard that reads the
    # claim and make every withdrawal revert; the model debits before the payout.
    debit = result.diff.index("balanceOf[msg.sender] = 0;")
    assert result.diff.index("require(balanceOf[msg.sender] >= amount);") < debit
    assert debit < result.diff.index("token.transfer(msg.sender, amount);")


def test_remediate_refuses_without_a_compatibility_record() -> None:
    result = remediate(str(SOLVENCY), contract="VulnerableBank",
                       compatibility=None)
    assert result.status == "BLOCKED"
    assert "--compatibility" in result.reason


def test_fusion_ranks_independent_signals_and_never_an_eligibility_score(
        tmp_path: Path) -> None:
    context = build_context(_tree(tmp_path), changed=["Vault.sol"])
    plan = fuse(context)
    withdraw = next(item for item in plan.items if item.function == "withdraw")
    assert {"entry", "value-sink", "unguarded", "changed"} <= set(
        withdraw.components)
    assert any("not eligibility" in note for note in plan.notes)
    assert plan.items[0].rank >= withdraw.rank


def test_the_guide_names_the_forge_command() -> None:
    assert "forge" in grouped_names()
