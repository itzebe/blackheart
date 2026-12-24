"""Tests for the bridge fill-replay model and its coverage wiring.

The class: a spoke pays a relay's recorded amount without marking the relay
filled, so the same relay is paid twice. The second payout is backed by no
deposit of its own, so it drains the reserve other users' relays rely on. The
vulnerable model breaks with an attacker-reachable ``relay-paid-at-most-once``
violation; the guarded control (which refuses an already-filled relay) holds.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.bridge_targets import BridgeSpoke, GuardedBridgeSpoke
from blackheart.invariants.coverage import CATEGORY_EXTRA_KINDS, KIND_NOTE
from blackheart.invariants.registry import (
    DIFFERENTIAL_PAIRS,
    TARGET_SPECS,
    make_target,
)

INV = "relay-paid-at-most-once"
IMPACT = "reserve-covers-unfilled-claims"


def _run(cls, runs=600, steps=14):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_breaks_when_vulnerable_and_holds_when_guarded():
    v = _run(BridgeSpoke)
    g = _run(GuardedBridgeSpoke)
    assert v.failures, "the modelled double fill must be findable"
    assert all(f.reachable_by_attacker for f in v.failures), \
        "every violation must be attributable to the unprivileged filler"
    assert any(f.inv_id == INV for f in v.failures), f"expected {INV!r} to break"
    assert g.failures == [], "the guarded control must hold"


def test_the_double_fill_also_leaves_claims_unpayable():
    v = _run(BridgeSpoke)
    assert any(f.inv_id == IMPACT for f in v.failures), \
        "a double payment must leave the reserve short of the unfilled relays"


def test_registered_and_contrasts_through_the_registry():
    cfg = FuzzConfig(runs=500, steps_per_run=14, seed=0)
    vr = StatefulFuzzer(make_target("bridge-fill-replay"), cfg).run()
    gr = StatefulFuzzer(make_target("bridge-fill-replay-guarded"), cfg).run()
    assert [f for f in vr.failures if f.reachable_by_attacker]
    assert not gr.failures


def test_pairs_differ_only_in_the_fill_gate():
    v = BridgeSpoke()
    g = GuardedBridgeSpoke()
    st = v.reset()
    st.fills = {1: 1}
    # A relay already paid once: the vulnerable model pays again, the guarded refuses.
    assert v._may_fill(st, 1) is True
    assert g._may_fill(st, 1) is False
    # A relay never paid: both allow the first fill.
    assert v._may_fill(st, 2) is True
    assert g._may_fill(st, 2) is True


def test_pair_is_registered_and_in_the_differential_catalogue():
    names = {s.name for s in TARGET_SPECS}
    assert {"bridge-fill-replay", "bridge-fill-replay-guarded"} <= names
    assert any(a == "bridge-fill-replay" and b == "bridge-fill-replay-guarded"
               for a, b, _ in DIFFERENTIAL_PAIRS)


def test_kind_is_mapped_to_a_modelled_category():
    assert "bridge-fill-replay" in CATEGORY_EXTRA_KINDS["unbacked-debt"]
    assert "bridge-fill-replay" in KIND_NOTE
