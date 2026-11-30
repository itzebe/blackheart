"""Tests for signature-malleability, unbounded-loop-DoS and unchecked-underflow.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.more_targets import (
    GuardedSignatureMalleabilityToken,
    GuardedUnboundedLoopDistributor,
    GuardedUncheckedUnderflowToken,
    LoopState,
    SignatureMalleabilityToken,
    UnboundedLoopDistributor,
    UncheckedUnderflowToken,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_signature_malleability_is_exploitable_and_guarded_is_not():
    vuln = _run(SignatureMalleabilityToken)
    guard = _run(GuardedSignatureMalleabilityToken)
    assert vuln.failures, "spending a malleated twin must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "authorization-used-once" for f in vuln.failures)
    assert guard.failures == [], "binding to the nonce must reject the mutated twin"


def test_unbounded_loop_dos_is_exploitable_and_guarded_is_not():
    vuln = _run(UnboundedLoopDistributor)
    guard = _run(GuardedUnboundedLoopDistributor)
    assert vuln.failures, "growing the loop past the gas budget must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "distribution-never-stalls" for f in vuln.failures)
    assert guard.failures == [], "a bounded batch must keep distribution progressing"


def test_unchecked_underflow_is_exploitable_and_guarded_is_not():
    vuln = _run(UncheckedUnderflowToken)
    guard = _run(GuardedUncheckedUnderflowToken)
    assert vuln.failures, "an unchecked debit must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "supply-conserved" for f in vuln.failures)
    assert guard.failures == [], "a balance check must refuse the over-transfer"


def test_each_pair_differs_only_in_the_control():
    # Signature malleability: the dedupe key is the only difference.
    assert SignatureMalleabilityToken()._already_used(
        SignatureMalleabilityToken().reset(), "low") is False
    nonce = GuardedSignatureMalleabilityToken().reset()
    nonce.nonce_used = True
    assert GuardedSignatureMalleabilityToken()._already_used(nonce, "high") is True
    # Unbounded loop: unbounded pass vs bounded batch is the only difference.
    v = LoopState(members=5, cursor=0)
    UnboundedLoopDistributor()._process(v)
    assert v.stalled == 1 and v.cursor == 0
    g = LoopState(members=5, cursor=0)
    GuardedUnboundedLoopDistributor()._process(g)
    assert g.stalled == 0 and g.cursor == UnboundedLoopDistributor.GAS_CAP
    # Unchecked underflow: the balance check is the only difference.
    vu = UncheckedUnderflowToken().reset()
    assert UncheckedUnderflowToken()._debit(vu, 150) is True
    assert vu.balance["attacker"] > vu.total_supply
    gu = GuardedUncheckedUnderflowToken().reset()
    assert GuardedUncheckedUnderflowToken()._debit(gu, 150) is False
    assert gu.balance["attacker"] == 100


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("signature-malleability", SignatureMalleabilityToken),
        ("unbounded-loop-dos", UnboundedLoopDistributor),
        ("unchecked-underflow", UncheckedUnderflowToken),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("signature-malleability", "signature-malleability-guarded"),
        ("unbounded-loop-dos", "unbounded-loop-dos-guarded"),
        ("unchecked-underflow", "unchecked-underflow-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "unchecked-underflow" in cov["accounting-manipulation"].targets
    assert "signature-malleability" in cov["signature-bypass"].targets
    assert "unbounded-loop-dos" in cov["denial-of-service"].targets
