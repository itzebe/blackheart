"""Tests for permit-deadline-bypass, liquidation-overpay and oracle-decimals-mismatch.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.edge_targets import (
    GuardedLiquidationOverpay,
    GuardedOracleDecimalMismatch,
    GuardedPermitDeadlineBypass,
    LiquidationOverpay,
    OracleDecimalMismatch,
    PermitDeadlineBypass,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_permit_deadline_bypass_is_exploitable_and_guarded_is_not():
    vuln = _run(PermitDeadlineBypass)
    guard = _run(GuardedPermitDeadlineBypass)
    assert vuln.failures, "accepting an expired signature must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-expired-authorization" for f in vuln.failures)
    assert guard.failures == [], "a deadline check must refuse the expired signature"


def test_liquidation_overpay_is_exploitable_and_guarded_is_not():
    vuln = _run(LiquidationOverpay)
    guard = _run(GuardedLiquidationOverpay)
    assert vuln.failures, "seizing more than the collateral must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "liquidation-never-drains-protocol" for f in vuln.failures)
    assert guard.failures == [], "capping the seize at the collateral must keep the protocol whole"


def test_oracle_decimals_mismatch_is_exploitable_and_guarded_is_not():
    vuln = _run(OracleDecimalMismatch)
    guard = _run(GuardedOracleDecimalMismatch)
    assert vuln.failures, "a wrong feed scale must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-overborrow" for f in vuln.failures)
    assert guard.failures == [], "the correct feed scale must cap the borrow at true value"


def test_each_pair_differs_only_in_the_control():
    # Permit deadline: the expiry check is the only difference.
    st = PermitDeadlineBypass().reset()
    st.now = 20
    assert PermitDeadlineBypass()._valid(st) is True
    assert GuardedPermitDeadlineBypass()._valid(st) is False
    # Liquidation overpay: the seize cap is the only difference.
    assert LiquidationOverpay()._seize(LiquidationOverpay().reset()) == 120
    assert GuardedLiquidationOverpay()._seize(GuardedLiquidationOverpay().reset()) == 80
    # Oracle decimals: the scale is the only difference.
    assert OracleDecimalMismatch()._price(OracleDecimalMismatch().reset()) == 10**10
    assert GuardedOracleDecimalMismatch()._price(
        GuardedOracleDecimalMismatch().reset()) == 1


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("permit-deadline-bypass", PermitDeadlineBypass),
        ("liquidation-overpay", LiquidationOverpay),
        ("oracle-decimals-mismatch", OracleDecimalMismatch),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("permit-deadline-bypass", "permit-deadline-bypass-guarded"),
        ("liquidation-overpay", "liquidation-overpay-guarded"),
        ("oracle-decimals-mismatch", "oracle-decimals-mismatch-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "permit-deadline-bypass" in cov["signature-bypass"].targets
    assert "liquidation-overpay" in cov["liquidation-bypass"].targets
    assert "oracle-decimals-mismatch" in cov["decimals-mismatch"].targets
