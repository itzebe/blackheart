"""Tests for amm-first-depositor-donation, unchecked-mul-overflow and ecrecover-zero-signer.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.market_targets import (
    AmmFirstDepositorDonation,
    EcrecoverZeroSigner,
    GuardedAmmFirstDepositorDonation,
    GuardedEcrecoverZeroSigner,
    GuardedUncheckedMulOverflow,
    UncheckedMulOverflow,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_amm_first_depositor_donation_is_exploitable_and_guarded_is_not():
    vuln = _run(AmmFirstDepositorDonation)
    guard = _run(GuardedAmmFirstDepositorDonation)
    assert vuln.failures, "a donation that rounds a later deposit to zero shares must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "attacker-cannot-extract-victim-deposit" for f in vuln.failures)
    assert guard.failures == [], "a one-share floor must keep the victim's deposit"


def test_unchecked_mul_overflow_is_exploitable_and_guarded_is_not():
    vuln = _run(UncheckedMulOverflow)
    guard = _run(GuardedUncheckedMulOverflow)
    assert vuln.failures, "a fee that wraps to zero must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "fee-collected-covers-output" for f in vuln.failures)
    assert guard.failures == [], "a checked fee must collect the true fee"


def test_ecrecover_zero_signer_is_exploitable_and_guarded_is_not():
    vuln = _run(EcrecoverZeroSigner)
    guard = _run(GuardedEcrecoverZeroSigner)
    assert vuln.failures, "accepting ecrecover's zero address must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "attacker-cannot-drain-vault" for f in vuln.failures)
    assert guard.failures == [], "rejecting the zero address must stop the drain"


def test_each_pair_differs_only_in_the_control():
    st = AmmFirstDepositorDonation().reset()
    st.total_shares = 1
    st.reserve = 10**6 + 1
    assert AmmFirstDepositorDonation()._shares_for(st, 1000) == 0
    assert GuardedAmmFirstDepositorDonation()._shares_for(st, 1000) == 1
    assert UncheckedMulOverflow()._fee(UncheckedMulOverflow().reset(), 2**255) == 0
    assert GuardedUncheckedMulOverflow()._fee(
        GuardedUncheckedMulOverflow().reset(), 2**255) == 2**255 * 100 // 10000
    assert EcrecoverZeroSigner()._signer_ok(EcrecoverZeroSigner().reset()) is True
    assert GuardedEcrecoverZeroSigner()._signer_ok(
        GuardedEcrecoverZeroSigner().reset()) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("amm-first-depositor-donation", AmmFirstDepositorDonation),
        ("unchecked-mul-overflow", UncheckedMulOverflow),
        ("ecrecover-zero-signer", EcrecoverZeroSigner),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("amm-first-depositor-donation", "amm-first-depositor-donation-guarded"),
        ("unchecked-mul-overflow", "unchecked-mul-overflow-guarded"),
        ("ecrecover-zero-signer", "ecrecover-zero-signer-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "amm-first-depositor-donation" in cov["slippage-manipulation"].targets
    assert "unchecked-mul-overflow" in cov["asset-theft"].targets
    assert "ecrecover-zero-signer" in cov["access-control"].targets
