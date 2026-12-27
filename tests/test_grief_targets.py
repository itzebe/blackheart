"""Tests for the gas-griefing, rate-limit and selector-clash models.

Three control-flow classes the ledger did not model:

* ``gas-griefing-63-64`` -- forwarding all gas leaves the caller 1/64 and no room
  for its own cleanup (EIP-150).
* ``rate-limit-bypass`` -- a per-transaction cap with no cumulative window cap.
* ``selector-clash`` -- a proxy function shadows an implementation function.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import CATEGORY_EXTRA_KINDS, KIND_NOTE
from blackheart.invariants.grief_targets import (
    CAPACITY,
    CLEANUP_COST,
    GAS_BUDGET,
    PER_TX_LIMIT,
    REFILL_PER_BLOCK,
    UPGRADE_TO,
    WINDOW_BLOCKS,
    GasGriefing,
    GuardedGasGriefing,
    GuardedRateLimitBypass,
    GuardedSelectorClash,
    RateLimitBypass,
    SelectorClash,
    _window_sum,
)
from blackheart.invariants.registry import (
    DIFFERENTIAL_PAIRS,
    TARGET_SPECS,
    make_target,
)

GAS_INV = "state-not-left-partial"
RATE_INV = "window-limit-respected"
SEL_INV = "implementation-function-reachable"


def _run(cls, runs=400, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_gas_griefing_breaks_and_guarded_holds():
    v = _run(GasGriefing)
    g = _run(GuardedGasGriefing)
    assert any(f.inv_id == GAS_INV for f in v.failures)
    assert all(f.reachable_by_attacker for f in v.failures)
    assert g.failures == []


def test_the_63_64_rule_is_what_breaks_it():
    v = GasGriefing()
    st = v.reset()
    v.step(st, "trigger", "attacker", {"burn": GAS_BUDGET})
    # The callee consumes 63/64, leaving 1/64 -- less than the cleanup costs.
    assert GAS_BUDGET // 64 < CLEANUP_COST
    assert st.partial is True
    g = GuardedGasGriefing()
    sg = g.reset()
    g.step(sg, "trigger", "attacker", {"burn": GAS_BUDGET})
    assert sg.cleaned is True and sg.partial is False


def test_rate_limit_bypass_breaks_and_guarded_holds():
    v = _run(RateLimitBypass)
    g = _run(GuardedRateLimitBypass)
    assert any(f.inv_id == RATE_INV for f in v.failures)
    assert all(f.reachable_by_attacker for f in v.failures)
    assert g.failures == []


def test_splitting_across_transactions_is_the_bypass():
    """Several per-transaction-legal transfers exceed the sustainable rate."""
    ceiling = CAPACITY + REFILL_PER_BLOCK * WINDOW_BLOCKS
    v = RateLimitBypass()
    st = v.reset()
    for _ in range(7):
        v.step(st, "bridge", "attacker", {"amount": PER_TX_LIMIT})
    assert _window_sum(st) > ceiling
    g = GuardedRateLimitBypass()
    sg = g.reset()
    for _ in range(7):
        g.step(sg, "bridge", "attacker", {"amount": PER_TX_LIMIT})
    assert _window_sum(sg) <= ceiling


def test_the_bucket_refills_and_the_guard_still_caps():
    """The model has a refill curve, not a fixed window."""
    g = GuardedRateLimitBypass()
    st = g.reset()
    for _ in range(7):
        g.step(st, "bridge", "attacker", {"amount": PER_TX_LIMIT})
    assert st.tokens == CAPACITY - 3 * PER_TX_LIMIT  # 3 transfers fit, then the cap
    g.step(st, "advance", "attacker", {"blocks": WINDOW_BLOCKS})
    assert st.tokens == CAPACITY  # refilled to capacity after the window
    # The refilled bucket accepts one more transfer, then refuses again.
    g.step(st, "bridge", "attacker", {"amount": PER_TX_LIMIT})
    assert st.tokens == CAPACITY - PER_TX_LIMIT


def test_selector_clash_breaks_and_guarded_holds():
    v = _run(SelectorClash)
    g = _run(GuardedSelectorClash)
    assert any(f.inv_id == SEL_INV for f in v.failures)
    assert all(f.reachable_by_attacker for f in v.failures)
    assert g.failures == []


def test_the_clashing_upgrade_is_refused_by_the_guard():
    v = SelectorClash()
    st = v.reset()
    v.step(st, "upgrade", "attacker", {"impl_selector": UPGRADE_TO})
    assert st.reachable["burn"] is False
    g = GuardedSelectorClash()
    sg = g.reset()
    g.step(sg, "upgrade", "attacker", {"impl_selector": UPGRADE_TO})
    assert sg.reachable["burn"] is True


def test_all_three_contrast_through_the_registry():
    cfg = FuzzConfig(runs=300, steps_per_run=10, seed=0)
    for vuln, guard in (("gas-griefing-63-64", "gas-griefing-63-64-guarded"),
                        ("rate-limit-bypass", "rate-limit-bypass-guarded"),
                        ("selector-clash", "selector-clash-guarded")):
        vr = StatefulFuzzer(make_target(vuln), cfg).run()
        gr = StatefulFuzzer(make_target(guard), cfg).run()
        assert [f for f in vr.failures if f.reachable_by_attacker], vuln
        assert not gr.failures, guard


def test_registered_and_in_the_differential_catalogue():
    names = {s.name for s in TARGET_SPECS}
    assert {"gas-griefing-63-64", "gas-griefing-63-64-guarded",
            "rate-limit-bypass", "rate-limit-bypass-guarded",
            "selector-clash", "selector-clash-guarded"} <= names
    pairs = {(a, b) for a, b, _ in DIFFERENTIAL_PAIRS}
    assert ("gas-griefing-63-64", "gas-griefing-63-64-guarded") in pairs
    assert ("rate-limit-bypass", "rate-limit-bypass-guarded") in pairs
    assert ("selector-clash", "selector-clash-guarded") in pairs


def test_kinds_are_mapped_to_modelled_categories():
    assert "gas-griefing-63-64" in CATEGORY_EXTRA_KINDS["denial-of-service"]
    assert "rate-limit-bypass" in CATEGORY_EXTRA_KINDS["cross-chain-replay"]
    assert "selector-clash" in CATEGORY_EXTRA_KINDS["access-control"]
    for k in ("gas-griefing-63-64", "rate-limit-bypass", "selector-clash"):
        assert k in KIND_NOTE
