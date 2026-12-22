"""Acceptance bar for ``role-authorization``: a role table is a trust root.

The class: an AccessControl-shaped contract gates operations on
``hasRole[ROLE][msg.sender]`` and keeps that table in
``mapping(bytes32 => mapping(address => bool))``. Nothing about it is a balance
or an owner slot, so an unguarded ``grantRole`` let any address hand itself
``MINTER_ROLE`` and mint with no invariant to break.

The load-bearing properties are that the derivation is narrow (a two-level
*numeric* ledger is an allowance, not a role; a table nobody reads in a guard is
not an authority), that the guarded twin holds, and that the control the
certificate implies is proven — including that a guard which refuses everyone is
not accepted as a fix.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.control import load_source_tree
from blackheart.ingest.model_gap import _scan_registry
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.synthesize import synthesize
from blackheart.models import AttackStep
from blackheart.patch import Patch, prove_patch, synthesise_patch
from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.toolchain.enforce import self_test_record

ROOT = Path(__file__).resolve().parent.parent
ROLES = ROOT / "tests" / "fixtures" / "roles"
INVARIANT = "role-authorization:hasRole"


def _surface(root: Path, name: str):
    files = load_source_tree(str(root), suffixes=(".sol",))
    return _scan_registry(files)[name]


@pytest.mark.parametrize("name", ["RoleVault", "RoleVaultGuarded"])
def test_the_property_is_derived_from_a_role_table_read_in_a_guard(name: str) -> None:
    # The property is the shape's, so both twins derive it; otherwise the
    # guarded twin's clean verdict would be vacuous.
    target, _report = synthesize(_surface(ROLES, name))
    assert INVARIANT in [i.inv_id for i in target.invariants()]


def test_the_certifier_breaks_it_with_one_unprivileged_step() -> None:
    result = run_source_pipeline(PipelineConfig(
        source_path=str(ROLES), contract_name="RoleVault"))
    assert result.status == "REPRODUCED"
    assert result.invariant_id == INVARIANT
    sequence = result.certificate["minimal_sequence"]
    assert len(sequence) == 1
    step = sequence[0]
    assert step["action"] == "grantRole"
    assert step["actor"] == "attacker"
    # The actor grants itself: no owner, no key, no prior state.
    assert step["params"]["account"] == "attacker"
    assert result.certificate["reachable_by_attacker"] is True


def test_the_guarded_twin_holds_it() -> None:
    result = run_source_pipeline(PipelineConfig(
        source_path=str(ROLES), contract_name="RoleVaultGuarded"))
    assert result.status == "NO_VIOLATION"


def test_a_two_level_numeric_ledger_is_not_a_role_table(tmp_path: Path) -> None:
    # ``allowance[owner][spender]`` is read in a guard and written two levels
    # deep, but its leaf is an amount: accusing it would make every ERC-20 an
    # authority table.
    (tmp_path / "Allowance.sol").write_text(
        """pragma solidity ^0.8.20;
contract Allowance {
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public balanceOf;
    uint256 public total;
    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }
    function transferFrom(address from, address to, uint256 amount) external {
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}
""", encoding="utf-8")
    target, _report = synthesize(_surface(tmp_path, "Allowance"))
    assert not [i for i in target.invariants()
                if i.inv_id.startswith("role-authorization:")]


def test_a_vote_receipt_read_and_written_by_one_operation_is_not_a_role(
        tmp_path: Path) -> None:
    # ``require(!voted[id][msg.sender]); voted[id][msg.sender] = true`` is a
    # two-level bool table read in a guard, and it is a per-actor flag, not an
    # authority: a role gates *other* operations. Measured first as a false
    # positive on tests/fixtures/governance, on both twins.
    (tmp_path / "Ballot.sol").write_text(
        """pragma solidity ^0.8.20;
contract Ballot {
    mapping(uint256 => mapping(address => bool)) public voted;
    mapping(uint256 => uint256) public yes;
    function vote(uint256 id) external {
        require(!voted[id][msg.sender], "voted");
        voted[id][msg.sender] = true;
        yes[id] += 1;
    }
}
""", encoding="utf-8")
    target, _report = synthesize(_surface(tmp_path, "Ballot"))
    assert not [i for i in target.invariants()
                if i.inv_id.startswith("role-authorization:")]


def test_a_table_nobody_reads_in_a_guard_is_not_an_authority(
        tmp_path: Path) -> None:
    # A bookkeeping flag table is not a role: nothing is gated on it, so adding
    # a row breaks nothing.
    (tmp_path / "Flags.sol").write_text(
        """pragma solidity ^0.8.20;
contract Flags {
    mapping(bytes32 => mapping(address => bool)) public flagged;
    function setFlag(bytes32 flag, address who) external { flagged[flag][who] = true; }
    function clearFlag(bytes32 flag, address who) external { flagged[flag][who] = false; }
}
""", encoding="utf-8")
    target, _report = synthesize(_surface(tmp_path, "Flags"))
    assert not [i for i in target.invariants()
                if i.inv_id.startswith("role-authorization:")]


def _protocol():
    files = load_source_tree(str(ROLES), suffixes=(".sol",))
    registry = _scan_registry(files)
    target, _report = build_protocol(
        {"RoleVault": registry["RoleVault"]}, infer_links=True)
    return target


def _witness() -> list[AttackStep]:
    return [AttackStep(index=0, action="RoleVault.grantRole", actor="attacker",
                       params={"role": "0x", "account": "attacker"})]


def test_the_guard_the_shape_implies_is_derived_and_proven() -> None:
    target = _protocol()
    steps = _witness()
    patch = synthesise_patch(target, steps, f"RoleVault:{INVARIANT}")
    assert patch is not None and patch.strategy == "role-guard"
    assert patch.condition == "hasRole[role][msg.sender]"
    result = prove_patch(target, patch, steps, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.target_violations and not result.patched_violations


def test_a_guard_that_refuses_everyone_is_not_a_control() -> None:
    # The differential alone cannot tell a fix from a wall: the patched
    # operation must still complete for a caller that holds the role.
    target = _protocol()
    steps = _witness()
    wall = Patch(strategy="role-guard", invariant=f"RoleVault:{INVARIANT}",
                 operation="RoleVault.grantRole",
                 condition="false", guard=("num", 0),
                 slot="hasRole", key="role")
    result = prove_patch(target, wall, steps, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"
    assert "blanket refusal" in result.reason


def test_the_funnel_measures_the_pair_as_a_property() -> None:
    from blackheart.funnel import run_funnel

    report = run_funnel(str(ROLES))
    assert "role-authorization" in report.families()
    assert report.blocked() == ""


def test_a_per_caller_table_is_not_a_role_authority() -> None:
    # Every writer keys the table on the caller's own account
    # (``enabled[msg.sender][module]``: a vault enabling a module on itself). That
    # is a per-caller config, not a shared authority, so a membership change there
    # is not an unprivileged escalation and no invariant is derived for it.
    target, _ = synthesize(_surface(ROLES, "PerCallerConfig"))
    invs = {i.inv_id for i in target.invariants()}
    assert "role-authorization:enabled" not in invs
    # A table that also has a global writer (any role id) can be grown for other
    # accounts, so it stays a role table -- the exemption is only for wholly
    # caller-scoped tables, never a blanket one.
    assert "role-authorization:mixed" in invs
