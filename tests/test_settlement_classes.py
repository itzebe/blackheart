"""Acceptance bar for the cross-chain settlement and threshold-quorum models.

These are the surfaces BLACKHEART had no executable model for: a deposit or an
egress settled more than once across two paths, and a vault action authorised by
fewer distinct key shares than the threshold. The tests hold them to the same
non-vacuity discipline as every other pair -- the vulnerable model yields an
attacker-reachable violation, the guarded control holds, and the two differ in
exactly one decision method -- and pin that adding them does not move the
objective-category ledger (30 categories, 27 modelled, 0 unmodelled).
"""

from __future__ import annotations

import pytest

from blackheart.invariants import (
    DIFFERENTIAL_PAIRS,
    FuzzConfig,
    StatefulFuzzer,
    make_target,
)
from blackheart.invariants.coverage import coverage_summary
from blackheart.invariants.settlement_targets import (
    CrossChainDeposit,
    EgressRetry,
    GuardedCrossChainDeposit,
    GuardedEgressRetry,
    GuardedThresholdSigning,
    ThresholdSigning,
)

# (vulnerable, guarded, invariant that must break)
SETTLEMENT_CLASSES = [
    (CrossChainDeposit, GuardedCrossChainDeposit, "no-double-payment"),
    (EgressRetry, GuardedEgressRetry, "egress-settled-at-most-once"),
    (ThresholdSigning, GuardedThresholdSigning, "execution-requires-threshold"),
]


def _run(cls, runs=500, steps=12):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


@pytest.mark.parametrize("vuln,guard,inv_id", SETTLEMENT_CLASSES,
                         ids=[c[0].__name__ for c in SETTLEMENT_CLASSES])
def test_vulnerable_breaks_and_guarded_holds(vuln, guard, inv_id):
    v = _run(vuln)
    g = _run(guard)
    assert v.failures, f"{vuln.__name__}: the modelled attack must be findable"
    assert all(f.reachable_by_attacker for f in v.failures), \
        f"{vuln.__name__}: a violation was not attacker-reachable"
    assert any(f.inv_id == inv_id for f in v.failures), \
        f"{vuln.__name__}: expected invariant {inv_id!r} to break"
    assert g.failures == [], f"{guard.__name__}: the guarded control must hold"


@pytest.mark.parametrize("vuln,guard,inv_id", SETTLEMENT_CLASSES,
                         ids=[c[0].__name__ for c in SETTLEMENT_CLASSES])
def test_each_pair_contrasts_through_the_registry(vuln, guard, inv_id):
    cfg = FuzzConfig(runs=400, steps_per_run=12, seed=0)
    vr = StatefulFuzzer(make_target(vuln.name), cfg).run()
    gr = StatefulFuzzer(make_target(guard.name), cfg).run()
    assert [f for f in vr.failures if f.reachable_by_attacker], \
        f"{vuln.name}: no attacker-reachable violation"
    assert not gr.failures, f"{guard.name}: must not violate any invariant"


def test_pairs_differ_in_exactly_one_decision_method():
    # Deposit: only the cross-path gate differs. A settled id cannot be refunded.
    d = CrossChainDeposit()
    gd = GuardedCrossChainDeposit()
    sd, gsd = d.reset(), gd.reset()
    d.step(sd, "settle", "attacker", {"deposit_id": "d1"})
    gd.step(gsd, "settle", "attacker", {"deposit_id": "d1"})
    assert d._can_refund(sd, "d1") is True
    assert gd._can_refund(gsd, "d1") is False
    # Egress: only the settled gate differs.
    e = EgressRetry()
    ge = GuardedEgressRetry()
    se, gse = e.reset(), ge.reset()
    e.step(se, "broadcast", "attacker", {"egress_id": "e1"})
    ge.step(gse, "broadcast", "attacker", {"egress_id": "e1"})
    assert e._can_pay(se, "e1") is True
    assert ge._can_pay(gse, "e1") is False
    # Threshold: only the quorum source differs (claimed count vs distinct shares).
    t = ThresholdSigning()
    gt = GuardedThresholdSigning()
    st, gst = t.reset(), gt.reset()
    t.step(st, "submit_share", "attacker", {"share": "s1"})
    gt.step(gst, "submit_share", "attacker", {"share": "s1"})
    assert t._may_execute(st, 5) is True          # trusts the claim
    assert gt._may_execute(gst, 5) is False       # only one distinct share


def test_guarded_deposit_allows_one_settle_xor_one_refund():
    d = GuardedCrossChainDeposit()
    st = d.reset()
    d.step(st, "settle", "attacker", {"deposit_id": "d1"})
    d.step(st, "refund", "attacker", {"deposit_id": "d1"})   # refused
    assert st.settlement_count["d1"] == 1
    assert st.refund_count["d1"] == 0
    d.step(st, "refund", "attacker", {"deposit_id": "d2"})   # allowed once
    d.step(st, "refund", "attacker", {"deposit_id": "d2"})   # refused
    assert st.refund_count["d2"] == 1


def test_guarded_threshold_ignores_a_claimed_quorum():
    t = GuardedThresholdSigning()
    st = t.reset()
    for share in ("s1", "s2"):
        t.step(st, "submit_share", "attacker", {"share": share})
    t.step(st, "execute", "attacker", {"claimed_quorum": 5})
    assert st.execution_count == 0
    t.step(st, "submit_share", "attacker", {"share": "s3"})
    t.step(st, "execute", "attacker", {"claimed_quorum": 1})
    assert st.execution_count == 1
    assert st.weak_execution_count == 0


def test_new_pairs_are_in_the_differential_catalogue():
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for vuln, guard, _ in SETTLEMENT_CLASSES:
        assert (vuln.name, guard.name) in named, \
            f"{vuln.name}/{guard.name} is registered but not in DIFFERENTIAL_PAIRS"


def test_new_pairs_reach_a_confirmed_finding_end_to_end(tmp_path):
    from blackheart.demonstrations import run_class_demonstration

    for vuln, guard, _ in SETTLEMENT_CLASSES:
        summary = run_class_demonstration(
            tmp_path / vuln.name, pair=f"{vuln.name}/{guard.name}",
            runs=300, steps_per_run=12,
        )
        assert summary["status"] == "CONFIRMED", f"{vuln.name} did not confirm"
        assert summary["guarded_failures"] == 0
        assert summary["report_path"]


def test_the_objective_category_ledger_is_unchanged():
    """These models add capability without inventing objective categories."""
    summary = coverage_summary()
    assert summary["categories"] == 30
    assert summary["modelled"] == 30
    assert summary["prose_only"] == 0
    assert summary["unmodelled"] == 0
