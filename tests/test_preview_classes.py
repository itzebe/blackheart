"""Tests for erc4626-preview-mismatch, info-getter-leak and oracle-round-zero.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.preview_targets import (
    GetterLeak,
    GuardedGetterLeak,
    GuardedPreviewMismatch,
    GuardedRoundZero,
    PreviewMismatch,
    RoundZero,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_preview_mismatch_is_exploitable_and_guarded_is_not():
    vuln = _run(PreviewMismatch)
    guard = _run(GuardedPreviewMismatch)
    assert vuln.failures, "a redeem that pays less than its preview must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "redeem-at-least-preview" for f in vuln.failures)
    assert guard.failures == [], "a preview that matches the payout must hold"


def test_getter_leak_is_exploitable_and_guarded_is_not():
    vuln = _run(GetterLeak)
    guard = _run(GuardedGetterLeak)
    assert vuln.failures, "a getter that returns the secret to any caller must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "secret-not-leaked" for f in vuln.failures)
    assert guard.failures == [], "an owner-only getter must not leak"


def test_round_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(RoundZero)
    guard = _run(GuardedRoundZero)
    assert vuln.failures, "an uninitialised feed must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "borrow-within-true-collateral" for f in vuln.failures)
    assert guard.failures == [], "a zero round must be refused"


def test_each_pair_differs_only_in_the_control():
    st = PreviewMismatch().reset()
    assert PreviewMismatch()._actual_equals_preview(st) is False
    assert GuardedPreviewMismatch()._actual_equals_preview(st) is True
    st2 = GetterLeak().reset()
    assert GetterLeak()._may_read(st2, "attacker") is True
    assert GuardedGetterLeak()._may_read(st2, "attacker") is False
    st3 = RoundZero().reset()
    assert RoundZero()._round_valid(st3) is True
    assert GuardedRoundZero()._round_valid(st3) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("erc4626-preview-mismatch", PreviewMismatch),
        ("info-getter-leak", GetterLeak),
        ("oracle-round-zero", RoundZero),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("erc4626-preview-mismatch", "erc4626-preview-mismatch-guarded"),
        ("info-getter-leak", "info-getter-leak-guarded"),
        ("oracle-round-zero", "oracle-round-zero-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "erc4626-preview-mismatch" in cov["accounting-manipulation"].targets
    assert "info-getter-leak" in cov["info-disclosure"].targets
    assert "oracle-round-zero" in cov["oracle-manipulation"].targets
