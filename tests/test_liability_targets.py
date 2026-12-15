"""Tests for the balance-vs-liability drain model and its coverage wiring.

The class, modelled for an unprivileged caller: a ``withdraw``/``sweep`` entry
point that pays out the whole balance while a distinct party's accrued fees are
still owed. The vulnerable model breaks with an attacker-reachable
``balance-covers-liability`` violation; the guarded control (which pays out only
the excess) holds.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.liability_targets import GuardedTreasuryVault, TreasuryVault
from blackheart.invariants.registry import (
    DIFFERENTIAL_PAIRS,
    TARGET_SPECS,
    make_target,
)

INV = "balance-covers-liability"


def _run(cls, runs=500, steps=12):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_breaks_when_vulnerable_and_holds_when_guarded():
    v = _run(TreasuryVault)
    g = _run(GuardedTreasuryVault)
    assert v.failures, "the modelled drain must be findable"
    assert all(f.reachable_by_attacker for f in v.failures), \
        "every violation must be attributable to the unprivileged caller"
    assert any(f.inv_id == INV for f in v.failures), f"expected {INV!r} to break"
    assert g.failures == [], "the guarded control must hold"


def test_registered_and_contrasts_through_the_registry():
    cfg = FuzzConfig(runs=400, steps_per_run=12, seed=0)
    vr = StatefulFuzzer(make_target("liability-drain"), cfg).run()
    gr = StatefulFuzzer(make_target("liability-drain-guarded"), cfg).run()
    assert [f for f in vr.failures if f.reachable_by_attacker]
    assert not gr.failures


def test_pairs_differ_only_in_the_withdraw_amount():
    v = TreasuryVault()
    g = GuardedTreasuryVault()
    # Whole balance owed: the vulnerable pays it all out, the guarded pays nothing.
    assert v._withdraw_amount(10_000, 10_000) == 10_000
    assert g._withdraw_amount(10_000, 10_000) == 0
    # Excess over the liability: both pay the same excess.
    assert v._withdraw_amount(12_000, 10_000) == 12_000
    assert g._withdraw_amount(12_000, 10_000) == 2_000


def test_pair_is_registered_and_in_the_differential_catalogue():
    names = {s.name for s in TARGET_SPECS}
    assert {"liability-drain", "liability-drain-guarded"} <= names
    assert any(a == "liability-drain" and b == "liability-drain-guarded"
               for a, b, _ in DIFFERENTIAL_PAIRS)


def test_accounting_manipulation_lists_the_new_pair():
    row = {c.category: c for c in coverage_report()}["accounting-manipulation"]
    assert "liability-drain" in row.targets
