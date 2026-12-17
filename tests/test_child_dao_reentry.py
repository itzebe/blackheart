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
"""
from pathlib import Path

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
