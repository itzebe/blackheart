"""Tests for facet-storage-collision, tx-origin-auth and governance-double-execution.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target
from blackheart.invariants.trust_targets import (
    FacetStorageCollision,
    GovernanceDoubleExecution,
    GuardedFacetStorageCollision,
    GuardedGovernanceDoubleExecution,
    GuardedTxOriginAuth,
    TxOriginAuth,
)


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_facet_storage_collision_is_exploitable_and_guarded_is_not():
    vuln = _run(FacetStorageCollision)
    guard = _run(GuardedFacetStorageCollision)
    assert vuln.failures, "writing the setting into the balance slot must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "withdrawals-capped-at-balance" for f in vuln.failures)
    assert guard.failures == [], "a dedicated settings slot must keep the balance intact"


def test_tx_origin_auth_is_exploitable_and_guarded_is_not():
    vuln = _run(TxOriginAuth)
    guard = _run(GuardedTxOriginAuth)
    assert vuln.failures, "a phishing contract passing a tx.origin gate must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "attacker-cannot-drain-owner" for f in vuln.failures)
    assert guard.failures == [], "msg.sender must refuse the phishing contract"


def test_governance_double_execution_is_exploitable_and_guarded_is_not():
    vuln = _run(GovernanceDoubleExecution)
    guard = _run(GuardedGovernanceDoubleExecution)
    assert vuln.failures, "re-executing a passed proposal must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "proposal-executes-once" for f in vuln.failures)
    assert guard.failures == [], "an executed flag must stop the second payout"


def test_each_pair_differs_only_in_the_control():
    # Facet storage: the settings slot is the only difference.
    assert FacetStorageCollision()._fee_slot(FacetStorageCollision().reset()) == 1
    assert GuardedFacetStorageCollision()._fee_slot(
        GuardedFacetStorageCollision().reset()) == 5
    # tx.origin: the authorisation subject is the only difference.
    assert TxOriginAuth()._authorized(TxOriginAuth().reset()) is True
    assert GuardedTxOriginAuth()._authorized(GuardedTxOriginAuth().reset()) is False
    # Governance: marking executed is the only difference.
    vu = GovernanceDoubleExecution().reset()
    GovernanceDoubleExecution()._mark_executed(vu)
    assert vu.executed is False
    gu = GuardedGovernanceDoubleExecution().reset()
    GuardedGovernanceDoubleExecution()._mark_executed(gu)
    assert gu.executed is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("facet-storage-collision", FacetStorageCollision),
        ("tx-origin-auth", TxOriginAuth),
        ("governance-double-execution", GovernanceDoubleExecution),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("facet-storage-collision", "facet-storage-collision-guarded"),
        ("tx-origin-auth", "tx-origin-auth-guarded"),
        ("governance-double-execution", "governance-double-execution-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "tx-origin-auth" in cov["access-control"].targets
    assert "governance-double-execution" in cov["governance-manipulation"].targets
    assert "facet-storage-collision" in cov["storage-collision"].targets
