"""The DAO's class: a child-contract call before a payout-to-actor re-entry.

The DAO's ``splitDAO`` calls a child DAO, then pays the splitter through
``withdrawRewardFor`` -> ``rewardAccount.payOut`` -> the actor, and only then
zeroes the balance. The composed model already gives that payout a bounded
``__reenter__``; the missing shape was a *child-contract call before the
payout*, which used to block the path. This fixture proves the composed model
certifies it: the vulnerable vault breaks ``ether:solvency`` (the attacker is
paid twice from the same, not-yet-zeroed balance), and the guarded twin -- which
zeroes before it pays -- is clean.

The child is typed by an interface (``IChildDao``) that ``ChildDao`` implements,
so the composition resolves the interface-typed receiver to its one concrete
implementation. Two implementations would be ``ambiguous``, never guessed.

The DAO also *deploys* the child through a factory the tree does not contain
(``DAO_Creator``), so the address is a value the model cannot compute.
``ParentFactoryVault`` carries that shape: the factory's product is a symbolic
address of the declared return type (``__new__ChildDao``), and a call on it runs
``ChildDao``'s own code in the composition. Before that, the whole operation was
refused as a state-changing helper called from an expression.
"""
from pathlib import Path

from blackheart.control import load_source_tree
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "child_dao"


def _run(contract: str, tmp_path: Path):
    return run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE), contract_name=contract, protocol=True,
        max_depth=4, write_finding=False, write_report=False,
        evidence_root=str(tmp_path / "evidence"),
        in_scope=True, scope_reference="fixture:child_dao",
        authorization_gate_passed=True,
    ))


def test_the_child_dao_reentry_is_certified(tmp_path):
    result = _run("ParentVault", tmp_path)
    assert result.status in {"REPRODUCED", "STRONGLY_SUPPORTED", "CONFIRMED"}, result.to_dict()
    assert "ether:solvency" in result.invariant_id, result.invariant_id


def test_the_guarded_child_dao_vault_is_clean(tmp_path):
    result = _run("ParentVaultGuarded", tmp_path)
    assert result.status in {"NO_VIOLATION", "INCOMPLETE"}, result.to_dict()
    assert "ether:solvency" not in (result.invariant_id or "")


def test_a_factory_created_child_is_a_symbolic_address_of_its_declared_type():
    files = load_source_tree(str(FIXTURE))
    surfaces = {c.name: c for name, text in sorted(files.items())
                for c in scan_source(text, name)}
    target, report = synthesize(surfaces["ParentFactoryVault"], registry=surfaces)
    helper = target._helpers["createChild"]
    assert helper.modelled
    assert helper.return_types == ("ChildDao",)
    assert helper.return_expr == ("str", '"__new__ChildDao"')
    assert any("__new__ChildDao" in note for note in report.notes)
    assert target.op_model("withdraw").modelled


def test_a_created_child_address_resolves_to_its_declared_type():
    from blackheart.ingest.protocol import build_protocol
    files = load_source_tree(str(FIXTURE))
    surfaces = {c.name: c for name, text in sorted(files.items())
                for c in scan_source(text, name)}
    protocol, _ = build_protocol(surfaces, roots=("ParentFactoryVault",), infer_links=True)
    sub = protocol.reset()["ParentFactoryVault"]
    # An unset slot names no contract: the receiver is never guessed.
    assert protocol._receiver_from_state(
        "ParentFactoryVault", "newChild", sub, "attacker", {}, {}) == ()
    sub["newChild"] = "__new__ChildDao"
    assert protocol._receiver_from_state(
        "ParentFactoryVault", "newChild", sub, "attacker", {}, {}) == ("ChildDao",)
    sub["newChild"] = "__new__Unknown"
    assert protocol._receiver_from_state(
        "ParentFactoryVault", "newChild", sub, "attacker", {}, {}) == ()


def test_the_factory_child_dao_reentry_is_certified(tmp_path):
    result = _run("ParentFactoryVault", tmp_path)
    assert result.status in {"REPRODUCED", "STRONGLY_SUPPORTED", "CONFIRMED"}, result.to_dict()
    assert "ether:solvency" in result.invariant_id, result.invariant_id


def test_the_guarded_factory_child_dao_vault_is_clean(tmp_path):
    result = _run("ParentFactoryVaultGuarded", tmp_path)
    assert result.status in {"NO_VIOLATION", "INCOMPLETE"}, result.to_dict()
    assert "ether:solvency" not in (result.invariant_id or "")
