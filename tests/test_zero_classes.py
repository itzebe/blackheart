"""Tests for vault-zero-deposit, auction-zero-bid and oracle-derived-decimals.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target
from blackheart.invariants.zero_targets import (
    DerivedPriceDecimals,
    GuardedDerivedPriceDecimals,
    GuardedZeroBid,
    GuardedZeroDeposit,
    ZeroBid,
    ZeroDeposit,
)


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_zero_deposit_is_exploitable_and_guarded_is_not():
    vuln = _run(ZeroDeposit)
    guard = _run(GuardedZeroDeposit)
    assert vuln.failures, "a zero-asset deposit that mints a share must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "zero-deposit-mints-nothing" for f in vuln.failures)
    assert guard.failures == [], "a zero-asset check must stop the mint"


def test_zero_bid_is_exploitable_and_guarded_is_not():
    vuln = _run(ZeroBid)
    guard = _run(GuardedZeroBid)
    assert vuln.failures, "a zero bid that wins must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "zero-bid-never-wins" for f in vuln.failures)
    assert guard.failures == [], "a zero-bid refusal must hold"


def test_derived_price_decimals_is_exploitable_and_guarded_is_not():
    vuln = _run(DerivedPriceDecimals)
    guard = _run(GuardedDerivedPriceDecimals)
    assert vuln.failures, "a decimals-mismatched derived price must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-gain-on-derived-price" for f in vuln.failures)
    assert guard.failures == [], "normalising decimals must hold"


def test_each_pair_differs_only_in_the_control():
    st = ZeroDeposit().reset()
    assert ZeroDeposit()._rejects_zero(st, 0) is False
    assert GuardedZeroDeposit()._rejects_zero(st, 0) is True
    st2 = ZeroBid().reset()
    assert ZeroBid()._refuses_bid(st2, 0) is False
    assert GuardedZeroBid()._refuses_bid(st2, 0) is True
    st3 = DerivedPriceDecimals().reset()
    assert DerivedPriceDecimals()._normalizes_decimals(st3, 8, 6) is False
    assert GuardedDerivedPriceDecimals()._normalizes_decimals(st3, 8, 6) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("vault-zero-deposit", ZeroDeposit),
        ("auction-zero-bid", ZeroBid),
        ("oracle-derived-decimals", DerivedPriceDecimals),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("vault-zero-deposit", "vault-zero-deposit-guarded"),
        ("auction-zero-bid", "auction-zero-bid-guarded"),
        ("oracle-derived-decimals", "oracle-derived-decimals-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "vault-zero-deposit" in cov["accounting-manipulation"].targets
    assert "oracle-derived-decimals" in cov["decimals-mismatch"].targets
