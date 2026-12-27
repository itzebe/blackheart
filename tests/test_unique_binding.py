"""Acceptance bar for ``unique-binding``: a two-way index must agree with itself.

The class: a registry keeps ``mapping(address => bytes32) identities`` and
``mapping(bytes32 => address) owners``. Nothing about either is a balance, so no
accounting invariant covers it, and a second binding of a key another address
holds leaves one handle naming two addresses. The load-bearing properties are
that the derivation is *narrow* (an ERC-721 balance beside an owner is not a
binding and its reverse), that the guarded twin holds, and that the control the
certificate implies can be derived and proven.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.control import load_source_tree
from blackheart.ingest.model_gap import _scan_registry
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.synthesize import synthesize
from blackheart.models import AttackStep
from blackheart.patch import prove_patch, synthesise_patch
from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.toolchain.enforce import self_test_record

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "tests" / "fixtures" / "registry"
INVARIANT = "unique-binding:identities-owners"


def _surface(root: Path, name: str):
    files = load_source_tree(str(root), suffixes=(".sol",))
    return _scan_registry(files)[name]


def test_the_property_is_derived_from_the_two_way_index() -> None:
    target, report = synthesize(_surface(REGISTRY, "IdentityRegistry"))
    assert INVARIANT in report.invariants
    spec = next(i for i in target.invariants() if i.inv_id == INVARIANT)
    assert spec.severity_if_broken == "high"


def test_the_guarded_twin_derives_the_same_property() -> None:
    # The property is the shape's, not the vulnerable contract's: a derivation
    # that only fires on the twin would be a signature, not an invariant.
    target, report = synthesize(_surface(REGISTRY, "IdentityRegistryGuarded"))
    assert INVARIANT in report.invariants


def test_the_certifier_breaks_it_on_the_vulnerable_registry() -> None:
    result = run_source_pipeline(PipelineConfig(
        source_path=str(REGISTRY), contract_name="IdentityRegistry"))
    assert result.status == "REPRODUCED"
    assert result.invariant_id == INVARIANT
    sequence = result.certificate["minimal_sequence"]
    # Two steps, unprivileged, no owner and no key: the attacker binds a handle
    # and then hands a second address the same one.
    assert len(sequence) == 2
    assert {step["actor"] for step in sequence} == {"attacker"}
    assert result.certificate["reachable_by_attacker"] is True


def test_the_guarded_twin_holds_it() -> None:
    result = run_source_pipeline(PipelineConfig(
        source_path=str(REGISTRY), contract_name="IdentityRegistryGuarded"))
    assert result.status == "NO_VIOLATION"


def test_an_erc721_shaped_pair_derives_nothing(tmp_path: Path) -> None:
    # ``balanceOf`` beside ``ownerOf`` is a balance and an owner, not a binding
    # and its reverse: pairing them would assert ``ownerOf[balanceOf[a]] == a``.
    (tmp_path / "Collectible.sol").write_text(
        """pragma solidity ^0.8.20;
contract Collectible {
    mapping(address => uint256) public balanceOf;
    mapping(uint256 => address) public ownerOf;
    function transferFrom(address from, address to, uint256 id) external {
        require(ownerOf[id] == from);
        balanceOf[from] -= 1;
        balanceOf[to] += 1;
        ownerOf[id] = to;
    }
}
""", encoding="utf-8")
    _target, report = synthesize(_surface(tmp_path, "Collectible"))
    assert not [i for i in report.invariants if i.startswith("unique-binding:")]


def test_two_maps_written_by_different_operations_derive_nothing(
        tmp_path: Path) -> None:
    # The two mappings share a type but no operation writes both, so they are
    # not an index of each other and the model must not claim they agree.
    (tmp_path / "TwoMaps.sol").write_text(
        """pragma solidity ^0.8.20;
contract TwoMaps {
    mapping(address => bytes32) public tag;
    mapping(bytes32 => address) public who;
    function setTag(bytes32 t) external { tag[msg.sender] = t; }
    function setWho(bytes32 t, address a) external { who[t] = a; }
}
""", encoding="utf-8")
    _target, report = synthesize(_surface(tmp_path, "TwoMaps"))
    assert not [i for i in report.invariants if i.startswith("unique-binding:")]


def _protocol():
    files = load_source_tree(str(REGISTRY), suffixes=(".sol",))
    registry = _scan_registry(files)
    target, _report = build_protocol(
        {"IdentityRegistry": registry["IdentityRegistry"]}, infer_links=True)
    return target


def test_a_guard_is_derived_for_a_parameter_key_and_proven() -> None:
    target = _protocol()
    steps = [
        AttackStep(index=0, action="IdentityRegistry.register", actor="attacker",
                   params={"handle": "0x"}),
        AttackStep(index=1, action="IdentityRegistry.register", actor="admin",
                   params={"handle": "0x"}),
    ]
    patch = synthesise_patch(target, steps, f"IdentityRegistry:{INVARIANT}")
    assert patch is not None and patch.strategy == "binding-guard"
    assert patch.condition == ("owners[handle] == address(0) || "
                               "owners[handle] == msg.sender")
    result = prove_patch(target, patch, steps, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.target_violations and not result.patched_violations


def test_no_guard_is_derived_when_the_key_is_a_local() -> None:
    # ``transferIdentity`` reads ``bytes32 handle = identities[msg.sender]``; a
    # guard at the top of the body would judge ``handle`` as zero and pass
    # vacuously, so the honest answer is no guard -- the fix there is a write.
    target = _protocol()
    steps = [
        AttackStep(index=0, action="IdentityRegistry.register", actor="attacker",
                   params={"handle": "0x"}),
        AttackStep(index=1, action="IdentityRegistry.transferIdentity",
                   actor="attacker", params={"to": "admin"}),
    ]
    assert synthesise_patch(target, steps, f"IdentityRegistry:{INVARIANT}") is None


def test_the_funnel_now_measures_the_registry_as_a_property() -> None:
    from blackheart.funnel import run_funnel

    report = run_funnel(str(REGISTRY))
    row = next(r for r in report.rows if r.name == "IdentityRegistry")
    assert row.status == "PROPERTY"
    assert any("unique-binding" in p for p in row.properties)
    assert "unique-binding" in report.families()
    assert report.blocked() == ""


@pytest.mark.parametrize("name", ["IdentityRegistry", "IdentityRegistryGuarded"])
def test_the_property_reaches_the_composed_model(name: str) -> None:
    # The pipeline certifies the composition, so the derivation must survive it
    # for both twins; otherwise the guarded twin's clean verdict is vacuous.
    result = run_source_pipeline(PipelineConfig(
        source_path=str(REGISTRY), contract_name=name, max_depth=4))
    assert result.status in {"REPRODUCED", "NO_VIOLATION"}
    assert result.certificate is not None
