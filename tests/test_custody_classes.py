"""Tests for threshold-non-owner, portfolio-margin-double-collateral and
erc721-callback-reentrancy.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.custody_targets import (
    DoubleCollateral,
    ERC721CallbackReentrancy,
    GuardedDoubleCollateral,
    GuardedERC721CallbackReentrancy,
    GuardedNonOwnerSignature,
    NonOwnerSignature,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_non_owner_signature_is_exploitable_and_guarded_is_not():
    vuln = _run(NonOwnerSignature)
    guard = _run(GuardedNonOwnerSignature)
    assert vuln.failures, "a non-owner signature completing a quorum must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "non-owner-cannot-authorise" for f in vuln.failures)
    assert guard.failures == [], "an owner-only quorum must refuse a non-owner signer"


def test_double_collateral_is_exploitable_and_guarded_is_not():
    vuln = _run(DoubleCollateral)
    guard = _run(GuardedDoubleCollateral)
    assert vuln.failures, "double-counted collateral must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "borrow-within-deposit" for f in vuln.failures)
    assert guard.failures == [], "debiting the source must stop the double count"


def test_erc721_callback_reentrancy_is_exploitable_and_guarded_is_not():
    vuln = _run(ERC721CallbackReentrancy)
    guard = _run(GuardedERC721CallbackReentrancy)
    assert vuln.failures, "an ERC721 receiver reentering redeem must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "attacker-cannot-exceed-vault" for f in vuln.failures)
    assert guard.failures == [], "burning before paying must stop the reentry"


def test_each_pair_differs_only_in_the_control():
    st = NonOwnerSignature().reset()
    assert NonOwnerSignature()._quorum_ok(st) is True
    assert GuardedNonOwnerSignature()._quorum_ok(st) is False
    st2 = DoubleCollateral().reset()
    assert DoubleCollateral()._debits_source(st2) is False
    assert GuardedDoubleCollateral()._debits_source(st2) is True
    st3 = ERC721CallbackReentrancy().reset()
    assert ERC721CallbackReentrancy()._burns_before_pay(st3) is False
    assert GuardedERC721CallbackReentrancy()._burns_before_pay(st3) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("threshold-non-owner", NonOwnerSignature),
        ("portfolio-margin-double-collateral", DoubleCollateral),
        ("erc721-callback-reentrancy", ERC721CallbackReentrancy),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("threshold-non-owner", "threshold-non-owner-guarded"),
        ("portfolio-margin-double-collateral", "portfolio-margin-double-collateral-guarded"),
        ("erc721-callback-reentrancy", "erc721-callback-reentrancy-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "erc721-callback-reentrancy" in cov["callback-reentrancy"].targets
    assert "portfolio-margin-double-collateral" in cov["liquidation-bypass"].targets
