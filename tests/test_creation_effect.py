"""An in-tree ``new T(...)`` applies T's constructor to the child's state.

The model never runs a constructor, and a deployment in an operation body was
rewritten to a bare marker with its arguments discarded, so a child's constructor
state came from T's *declared* seed and never from the values this creation passed.
That is the silent direction: an authority slot stayed zero, an operation behind it
reverted, and a real drain read as a bounded negative.

This is the acceptance bar for the creation-effect model:
* an applied creation writes the child's constructor state (``owner = creator``);
* a constructor that deploys the same type into several slots yields one instance
  per slot, each with its own bound state (``__new__T@Parent:slot``);
* an argument the model cannot resolve leaves the creation ``UNMODELLED`` with its
  ``file:line`` and makes the run ``INCOMPLETE`` -- never a zero read as clean;
* the fixture's drain is reachable *only* because the creation is applied.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import (
    _creation_bindings, _creation_effects, synthesize)
from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "factory_vault"


def _surfaces() -> dict:
    out = {}
    for path in sorted(FIXTURE.glob("*.sol")):
        for surface in scan_source(path.read_text(), path.name):
            out[surface.name] = surface
    return out


def _run(contract: str, tmp_path: Path):
    return run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE), contract_name=contract, protocol=True,
        max_depth=4, write_finding=False, write_report=False,
        evidence_root=str(tmp_path / "evidence"),
        in_scope=True, scope_reference="fixture:factory_vault",
        authorization_gate_passed=True,
    ))


def _creations(result) -> list[dict]:
    return list((result.model_coverage or {}).get("creations") or [])


# --------------------------------------------------------------------------- #
# The binding itself
# --------------------------------------------------------------------------- #

def test_a_constructor_creation_binds_its_arguments():
    surfaces = _surfaces()
    effects = _creation_effects(surfaces["FactoryVault"], surfaces)
    assert len(effects) == 1
    effect = effects[0]
    assert effect.child_type == "ChildVault"
    assert effect.marker == "__new__ChildVault@FactoryVault:child"
    assert effect.args == ("address(this)",)
    assert effect.function == "constructor"
    assert effect.file.endswith("FactoryVault.sol")
    assert effect.line > 0

    binding = _creation_bindings(
        surfaces["FactoryVault"], surfaces)[0]
    assert binding.applied
    # ``address(this)`` is the creating contract, so the child's ``owner`` is the
    # factory -- a known contract, never a fabricated privilege.
    assert dict(binding.seed) == {"owner": "FactoryVault"}


def test_a_caller_chosen_authority_is_unseeded_and_named():
    """The caller chooses it, so it is not a gap -- and not a guess either."""
    surfaces = _surfaces()
    bindings = {b.effect.function: b for b in _creation_bindings(
        surfaces["FactoryVaultUnresolvable"], surfaces)}
    binding = bindings["deploy"]
    assert binding.applied
    assert binding.unseeded == ("owner",)
    assert binding.seed == ()


def test_a_state_derived_argument_is_not_bound():
    surfaces = _surfaces()
    bindings = {b.effect.function: b for b in _creation_bindings(
        surfaces["FactoryVaultUnresolvable"], surfaces)}
    binding = bindings["deployConfigured"]
    assert not binding.applied
    assert "configured" in binding.reason
    assert binding.seed == ()


def test_an_operation_level_creation_binds_into_the_child_instance():
    source = """
    contract Child {
        uint256 public cap;
        constructor(uint256 _cap) { cap = _cap; }
        function poke() external {}
    }
    contract Parent {
        Child public child;
        function deploy() external { child = new Child(1000); }
        function use() external { child.poke(); }
    }
    """
    surfaces = {c.name: c for c in scan_source(source, "Inline.sol")}
    parent, report = synthesize(surfaces["Parent"], registry=surfaces)
    binding = report.creations[0]
    assert binding.effect.marker == "Child#2"
    assert dict(binding.seed) == {"cap": 1000}

    protocol, _ = build_protocol(surfaces, roots=("Parent",), infer_links=True)
    assert protocol.targets["Child#2"].seed.get("cap") == 1000


def test_the_composition_seeds_the_created_child():
    protocol, _ = build_protocol(
        _surfaces(), roots=("FactoryVault",), infer_links=True)
    assert protocol.targets["ChildVault@FactoryVault:child"].seed.get("owner") == "FactoryVault"


# --------------------------------------------------------------------------- #
# The pipeline verdicts
# --------------------------------------------------------------------------- #

def test_the_created_child_drain_is_reproduced(tmp_path):
    """The drain needs the child's owner set by the creation; it is found."""
    result = _run("FactoryVault", tmp_path)
    assert result.status in {"REPRODUCED", "STRONGLY_SUPPORTED", "CONFIRMED"}, \
        result.to_dict()
    assert "solvency" in (result.invariant_id or ""), result.invariant_id
    creation = _creations(result)[0]
    assert creation["status"] == "MODELLED"


def test_the_guarded_twin_is_not_a_violation(tmp_path):
    result = _run("FactoryVaultGuarded", tmp_path)
    assert result.status in {"NO_VIOLATION", "INCOMPLETE"}, result.to_dict()
    assert "solvency" not in (result.invariant_id or "")


def test_an_unresolvable_creation_makes_the_run_incomplete(tmp_path):
    result = _run("FactoryVaultUnresolvable", tmp_path)
    assert result.status == "INCOMPLETE", result.to_dict()
    assert (result.model_coverage or {}).get("complete") is False
    gaps = [c for c in _creations(result) if c["status"] == "UNMODELLED"]
    assert gaps, _creations(result)
    gap = gaps[0]
    assert gap["child_type"] == "ChildVault"
    assert gap["path"].endswith("FactoryVaultUnresolvable.sol")
    assert gap["line"] > 0
    assert "configured" in gap["reason"]
    # A creation gap is a named gap, never a clean verdict.
    assert any("gap" in str(reason).lower() for reason in (result.reasons or []))


def test_the_creation_effect_is_load_bearing(monkeypatch, tmp_path):
    """Without applying the creation the child's owner is zero and the drain is a
    bounded negative -- the false clean this model removes."""
    import blackheart.ingest.protocol as protocol

    monkeypatch.setattr(protocol, "_creation_seeds",
                        lambda reports: ({}, {}, []))
    result = _run("FactoryVault", tmp_path)
    assert result.status in {"INCOMPLETE", "NO_VIOLATION"}, result.to_dict()
    assert "solvency" not in (result.invariant_id or "")


def test_a_type_deployed_into_two_slots_is_two_instances():
    """A constructor that deploys the same type twice deploys two contracts.

    The single-instance model conflated ``extra`` and ``reward``: the two
    creations passed different arguments, the conflict rule applied neither, and
    an authority slot stayed zero. The slot is part of the marker now, so each
    deployment is its own instance with its own bound constructor state.
    """
    source = """
    contract Acct {
        address public owner;
        uint256 public payOwnerOnly;
        constructor(address _owner, bool _payOwnerOnly) {
            owner = _owner;
            payOwnerOnly = _payOwnerOnly ? 1 : 0;
        }
        function poke() external {}
    }
    contract Parent {
        Acct public extra;
        Acct public reward;
        constructor() {
            extra = new Acct(address(this), true);
            reward = new Acct(address(this), false);
        }
        function touch() external {
            extra.poke();
            reward.poke();
        }
    }
    """
    surfaces = {c.name: c for c in scan_source(source, "Two.sol")}
    parent, report = synthesize(surfaces["Parent"], registry=surfaces)
    assert sorted(b.effect.marker for b in report.creations) == [
        "__new__Acct@Parent:extra", "__new__Acct@Parent:reward"]
    assert parent.seed["extra"] == "__new__Acct@Parent:extra"
    assert parent.seed["reward"] == "__new__Acct@Parent:reward"

    protocol, _ = build_protocol(surfaces, roots=("Parent",), infer_links=True)
    assert protocol.targets["Acct@Parent:extra"].seed.get("payOwnerOnly") == 1
    assert protocol.targets["Acct@Parent:reward"].seed.get("payOwnerOnly") == 0
    # The creator is the account's legitimate owner, so the deployment is not an
    # authorization violation; an unprivileged write to it still is.
    inv = {i.inv_id: i for i in protocol.invariants()}
    reward_inv = inv["Acct@Parent:reward:authorization:owner"]
    assert reward_inv.evaluate({"Acct@Parent:reward": {"owner": "Parent"}}) is True
    assert reward_inv.evaluate({"Acct@Parent:reward": {"owner": "attacker"}}) is False
