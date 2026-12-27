"""A role guard written the way OpenZeppelin 5 writes it is a guard, not a gap.

``onlyRole`` delegates to ``_checkRole``, and ``_checkRole`` is *overloaded*
(``(bytes32)`` forwards to ``(bytes32,address)``). Disambiguating an inherited
overload renames the model, so the bare call at the modifier's call site named
nothing and the whole operation was refused as ``unresolved-internal-call``.
On a real tree that is every ``onlyRole``-guarded admin function -- on Ethos,
21 statements across the v2 and v1 contracts, which kept every target at
``INCOMPLETE MODEL COVERAGE``.

The pair is the ordinary access-control omission: ``grantRole`` behind
``onlyRole(ADMIN_ROLE)`` beside ``grantRoleUnsafe``, the same write with the
modifier left off, so an unprivileged caller joins ``MINTER_ROLE``.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.model_gap import profile_tree
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "role_guard"


def _model(name):
    path = HERE / f"{name}.sol"
    contract = next(c for c in scan_source(path.read_text(), str(path))
                    if c.kind == "contract")
    return synthesize(contract)


def test_the_overloaded_role_guard_resolves_instead_of_refusing_the_operation():
    target, report = _model("VulnerableRoles")
    assert not [u for u in report.unmodelled_statements if "_checkRole" in u]
    ops = {model.name for model in target.op_models()}
    assert {"grantRole", "mint", "grantRoleUnsafe"} <= ops


def test_the_guard_reads_the_role_table():
    target, _ = _model("VulnerableRoles")
    guarded = next(m for m in target.op_models() if m.name == "grantRole")
    assert guarded.modelled, guarded.unmodelled
    text = " ".join(guarded.guard_text)
    assert "_roles" in text or "hasRole" in text


def test_the_role_table_is_a_trust_root():
    _, report = _model("VulnerableRoles")
    assert "role-authorization:_roles" in report.invariants
    _, guarded = _model("GuardedRoles")
    assert "role-authorization:_roles" in guarded.invariants


def test_an_unguarded_grant_joins_a_role_and_breaks_it():
    target, _ = _model("VulnerableRoles")
    result = certify(target, CertifyConfig(max_depth=3, max_sequences=5000))
    broken = {v["invariant_id"] for v in result.violations}
    assert "role-authorization:_roles" in broken
    witness = next(v for v in result.violations
                   if v["invariant_id"] == "role-authorization:_roles")
    assert [step["action"] for step in witness["minimal_sequence"]] == ["grantRoleUnsafe"]
    assert witness["reachable_by_attacker"] is True


def test_the_guarded_twin_holds():
    target, _ = _model("GuardedRoles")
    result = certify(target, CertifyConfig(max_depth=3, max_sequences=5000))
    assert [v for v in result.violations
            if v["invariant_id"] == "role-authorization:_roles"] == []


def test_the_fixture_tree_has_no_unresolved_internal_call():
    profile, _ = profile_tree(str(HERE))
    assert "unresolved-internal-call" not in {gap.construct for gap in profile.gaps}
