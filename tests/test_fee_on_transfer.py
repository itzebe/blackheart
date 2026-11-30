"""The fee-on-transfer accounting detector.

``fee-on-transfer`` was a declared blind spot (``blackheart/discovery/blind.py``)
and a manipulation primitive, but had no executable vulnerable/guarded pair, so
every invariant search was blind to it. This pair closes that gap: the vulnerable
vault credits the requested amount while the token delivers less, so the ledger
over-states its holdings; the guarded vault credits what actually arrived.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import Coverage, coverage_report
from blackheart.invariants.fee_targets import (
    FeeOnTransferVault,
    GuardedFeeOnTransferVault,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_fee_on_transfer_is_exploitable_and_guarded_is_not():
    vuln = _run(FeeOnTransferVault)
    guard = _run(GuardedFeeOnTransferVault)
    assert vuln.failures, "crediting the nominal deposit must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    ids = {f.inv_id for f in vuln.failures}
    assert "ledger-never-exceeds-holdings" in ids
    assert "cumulative-credit-backed" in ids
    assert guard.failures == [], "crediting the received amount must hold the ledger"


def test_the_pair_differs_only_in_the_credit():
    """The differential must isolate one control, not a redesign."""
    assert FeeOnTransferVault()._credit_for(100, 99) == 100
    assert GuardedFeeOnTransferVault()._credit_for(100, 99) == 99


def test_pair_is_registered_and_in_the_differential_catalogue():
    assert isinstance(make_target("fee-on-transfer"), FeeOnTransferVault)
    assert isinstance(make_target("fee-on-transfer-guarded"), GuardedFeeOnTransferVault)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    assert ("fee-on-transfer", "fee-on-transfer-guarded") in named


def test_the_silent_transfer_category_lists_the_new_pair():
    cov = {c.category: c for c in coverage_report()}["silent-transfer-failure"]
    assert cov.coverage is Coverage.MODELLED
    assert "fee-on-transfer" in cov.targets
