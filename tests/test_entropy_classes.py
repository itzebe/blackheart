"""Tests for weak-randomness, oracle-incomplete-round and permit-zero-deadline.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.entropy_targets import (
    GuardedIncompleteRound,
    GuardedWeakRandomness,
    GuardedZeroDeadlinePermit,
    IncompleteRound,
    WeakRandomness,
    ZeroDeadlinePermit,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_weak_randomness_is_exploitable_and_guarded_is_not():
    vuln = _run(WeakRandomness)
    guard = _run(GuardedWeakRandomness)
    assert vuln.failures, "a biasable lottery must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "fair-win-rate" for f in vuln.failures)
    assert guard.failures == [], "an unbiasable source must keep the win rate fair"


def test_incomplete_round_is_exploitable_and_guarded_is_not():
    vuln = _run(IncompleteRound)
    guard = _run(GuardedIncompleteRound)
    assert vuln.failures, "an incomplete-round price must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "borrow-within-true-collateral" for f in vuln.failures)
    assert guard.failures == [], "a round-completeness check must refuse the stale answer"


def test_zero_deadline_permit_is_exploitable_and_guarded_is_not():
    vuln = _run(ZeroDeadlinePermit)
    guard = _run(GuardedZeroDeadlinePermit)
    assert vuln.failures, "a zero-deadline permit must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-permit-without-deadline" for f in vuln.failures)
    assert guard.failures == [], "a zero deadline must be refused"


def test_each_pair_differs_only_in_the_control():
    st = WeakRandomness().reset()
    assert WeakRandomness()._may_grind(st) is True
    assert GuardedWeakRandomness()._may_grind(st) is False
    st2 = IncompleteRound().reset()
    assert IncompleteRound()._round_complete(st2) is True
    assert GuardedIncompleteRound()._round_complete(st2) is False
    st3 = ZeroDeadlinePermit().reset()
    assert ZeroDeadlinePermit()._may_spend(st3) is True
    assert GuardedZeroDeadlinePermit()._may_spend(st3) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("weak-randomness", WeakRandomness),
        ("oracle-incomplete-round", IncompleteRound),
        ("permit-zero-deadline", ZeroDeadlinePermit),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("weak-randomness", "weak-randomness-guarded"),
        ("oracle-incomplete-round", "oracle-incomplete-round-guarded"),
        ("permit-zero-deadline", "permit-zero-deadline-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "oracle-incomplete-round" in cov["oracle-manipulation"].targets
    assert "permit-zero-deadline" in cov["replay-forgery"].targets
