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

import pytest

from blackheart.engines.solidity.base import resolve_tool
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


def test_remediate_accepts_a_single_source_file(tmp_path: Path) -> None:
    path = _access_tree(tmp_path) / "Access.sol"
    result = remediate(
        str(path), contract="Access", depth=2, max_sequences=10_000,
        compatibility=self_test_record(), repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert "require(msg.sender == owner" in result.diff


def test_remediate_verifies_a_protocol_patch_against_an_executed_control(
        tmp_path: Path) -> None:
    """The composed-target PoC: the certifier names ``protocol`` in the steps,
    the action prefix resolves the concrete contract, and the derived control
    rejects the same witness."""
    result = remediate(
        str(_access_tree(tmp_path)), contract="Access", protocol=True,
        depth=2, max_sequences=10_000, compatibility=self_test_record(),
        repository="blackheart", poc=True, poc_runner=_forge_runner)
    assert result.status == "PROVEN"
    assert result.patch_status == "VERIFIED_PATCH"
    assert result.poc["status"] == "PASS"
    assert result.poc_control["status"] == "FAIL"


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


def _completed(payload: dict) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["forge"], 0, json.dumps(payload), "")


def _forge_runner(command, cwd, timeout):
    """A forge-shaped runner: the target passes, the control fails."""
    test = command[command.index("--match-test") + 1]
    key = "failed" if "control" in test else "passed"
    return _completed({"test/Poc.t.sol:T": {key: [f"{test}()"]}})


def _access_tree(tmp_path: Path) -> Path:
    (tmp_path / "Access.sol").write_text(
        "pragma solidity 0.8.20;\n"
        "contract Access {\n"
        "    address public owner;\n"
        "    function setOwner(address who) external { owner = who; }\n"
        "}\n", encoding="utf-8")
    return tmp_path


def test_the_context_certifies_a_contract_and_names_the_witness(
        tmp_path: Path) -> None:
    context = build_context(_access_tree(tmp_path), certify=True, depth=2)
    access = next(item for item in context.contracts if item.name == "Access")
    assert access.verdict == "CERTIFIED"
    assert access.invariant == "authorization:owner"
    assert access.witness
    rendered = context.render()
    assert "verdict: CERTIFIED" in rendered
    assert "authorization:owner" in rendered


def test_the_context_is_a_reading_without_certify(tmp_path: Path) -> None:
    context = build_context(_tree(tmp_path))
    assert all(item.verdict == "" for item in context.contracts)


def test_a_model_with_no_invariant_is_incomplete_not_clean(tmp_path: Path) -> None:
    (tmp_path / "Plain.sol").write_text(
        "pragma solidity 0.8.20;\ncontract Plain { uint256 public x; }\n",
        encoding="utf-8")
    context = build_context(tmp_path, certify=True, depth=2)
    plain = next(item for item in context.contracts if item.name == "Plain")
    assert plain.verdict == "INCOMPLETE"
    assert "no invariant" in " ".join(plain.notes)


def test_a_review_escalates_a_bounded_miss() -> None:
    report = review(str(SOLVENCY), depth=1, certify_budget=10_000,
                    rounds=2, time_budget=120.0)
    assert report.escalated
    assert len(report.rounds) == 2
    assert report.rounds[0]["status"] not in ("REPRODUCED", "CERTIFIED_LEAD")
    assert report.has_witness
    assert "rounds:" in report.render()


def test_remediate_verifies_the_patch_against_an_executed_control(
        tmp_path: Path) -> None:
    result = remediate(
        str(_access_tree(tmp_path)), contract="Access", depth=2,
        max_sequences=10_000, compatibility=self_test_record(),
        repository="blackheart", poc=True, poc_runner=_forge_runner)
    assert result.status == "PROVEN"
    assert result.patch_status == "VERIFIED_PATCH"
    assert result.verified
    assert result.poc["status"] == "PASS"
    assert result.poc_control["status"] == "FAIL"
    assert "verified by execution" in result.render()


def test_remediate_rejects_a_patch_the_control_also_reproduces(
        tmp_path: Path) -> None:
    def runner(command, cwd, timeout):
        test = command[command.index("--match-test") + 1]
        return _completed({"test/Poc.t.sol:T": {"passed": [f"{test}()"]}})

    result = remediate(
        str(_access_tree(tmp_path)), contract="Access", depth=2,
        max_sequences=10_000, compatibility=self_test_record(),
        repository="blackheart", poc=True, poc_runner=runner)
    assert result.patch_status == "PATCH_REJECTED"
    assert not result.verified
    assert "did not survive execution" in result.render()


def test_remediate_reports_poc_unavailable_without_forge(
        tmp_path: Path) -> None:
    """The no-forge path, decided when the test runs rather than at collection.

    A collection-time ``skipif`` decides once, and this repository installs a
    missing tool *during* a run (``ensure_tool`` in the pipeline, hunt and ingest
    paths). A full suite that started without forge therefore skipped the live
    tests and still ran this one after forge had appeared, so it asserted the
    no-forge outcome on a host that had forge and failed with
    ``VERIFIED_PATCH != POC_UNAVAILABLE`` for a reason unrelated to its code.
    """
    if resolve_tool("forge") is not None:
        pytest.skip("forge is installed; the live path covers execution")
    result = remediate(
        str(_access_tree(tmp_path)), contract="Access", depth=2,
        max_sequences=10_000, compatibility=self_test_record(),
        repository="blackheart", poc=True)
    assert result.status == "PROVEN"
    assert result.patch_status == "POC_UNAVAILABLE"
    assert result.poc["status"] == "BLOCKED"
    assert "forge is not installed" in result.poc["detail"]


def test_fusion_hands_a_candidate_to_the_bounty_gate(tmp_path: Path) -> None:
    context = build_context(_tree(tmp_path))
    plan = fuse(context)
    assert plan.eligibility == "NOT_ASSESSED"
    assert "bounty gate" in plan.gate_command
    assert "eligibility: NOT_ASSESSED" in plan.render()
    gated = fuse(context, candidate={"candidate_id": "c1", "target": "Vault"})
    assert gated.eligibility == "F_NOT_ASSESSED"
    assert gated.gate and gated.gate["disposition"] == "F_NOT_ASSESSED"
    assert "eligibility: F_NOT_ASSESSED" in gated.render()
