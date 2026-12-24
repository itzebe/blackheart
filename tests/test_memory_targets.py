"""Tests for the caller-chosen memory-offset overwrite model and its wiring.

The class (Butter Network router, as described in the advisory): ``swapAndCall``
writes the swap amount at ``base + offset`` where ``offset`` is caller-chosen and
only lower-bounded, so a wrapping offset lands on the free memory pointer at
``0x40``; the next allocation then overwrites the call the router already
whitelisted, and it executes ``transferFrom`` on real tokens.

The vulnerable model breaks with an attacker-reachable
``validated-call-is-executed`` violation; the guarded control (which bounds the
offset so it cannot wrap) holds.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import CATEGORY_EXTRA_KINDS, KIND_NOTE
from blackheart.invariants.memory_targets import (
    FREE_PTR_SLOT,
    VALIDATED_SLOT,
    WRAPPING_OFFSET,
    ButterRouter,
    GuardedButterRouter,
)
from blackheart.invariants.registry import (
    DIFFERENTIAL_PAIRS,
    TARGET_SPECS,
    make_target,
)

FREE = "free-memory-pointer-intact"
CALL = "validated-call-is-executed"
DRAIN = "victim-funds-not-drained"


def _run(cls, runs=800, steps=12):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_breaks_when_vulnerable_and_holds_when_guarded():
    v = _run(ButterRouter)
    g = _run(GuardedButterRouter)
    assert v.failures, "the modelled memory overwrite must be findable"
    assert all(f.reachable_by_attacker for f in v.failures), \
        "every violation must be attributable to the unprivileged caller"
    assert any(f.inv_id == CALL for f in v.failures), f"expected {CALL!r} to break"
    assert g.failures == [], "the guarded control must hold"


def test_the_wrapping_offset_reaches_the_free_memory_pointer():
    v = ButterRouter()
    st = v.reset()
    v.step(st, "swapAndCall", "attacker", {"offset": WRAPPING_OFFSET})
    assert v._write_address(WRAPPING_OFFSET) == FREE_PTR_SLOT
    assert st.free_ptr == VALIDATED_SLOT
    assert st.mem[VALIDATED_SLOT] != st.validated


def test_the_drain_follows_the_overwrite():
    v = ButterRouter()
    st = v.reset()
    v.step(st, "swapAndCall", "attacker", {"offset": WRAPPING_OFFSET})
    v.step(st, "execute", "attacker", {})
    assert st.balances["victim"] == 0
    assert st.drained["attacker"] == 1_000


def test_pairs_differ_only_in_the_offset_bound():
    v = ButterRouter()
    g = GuardedButterRouter()
    # The wrapping offset is accepted (and wraps) in the vulnerable model.
    assert v._accepts(WRAPPING_OFFSET) is True
    assert v._write_address(WRAPPING_OFFSET) == FREE_PTR_SLOT
    # The guarded model refuses it, so no address is ever computed from it.
    assert g._accepts(WRAPPING_OFFSET) is False
    # An in-window offset behaves identically in both.
    assert v._accepts(64) is True and g._accepts(64) is True
    assert v._write_address(64) == g._write_address(64)


def test_registered_and_contrasts_through_the_registry():
    cfg = FuzzConfig(runs=600, steps_per_run=12, seed=0)
    vr = StatefulFuzzer(make_target("memory-offset-overwrite"), cfg).run()
    gr = StatefulFuzzer(make_target("memory-offset-overwrite-guarded"), cfg).run()
    assert [f for f in vr.failures if f.reachable_by_attacker]
    assert not gr.failures


def test_pair_is_registered_and_in_the_differential_catalogue():
    names = {s.name for s in TARGET_SPECS}
    assert {"memory-offset-overwrite", "memory-offset-overwrite-guarded"} <= names
    assert any(a == "memory-offset-overwrite" and b == "memory-offset-overwrite-guarded"
               for a, b, _ in DIFFERENTIAL_PAIRS)


def test_kind_is_mapped_to_a_modelled_category():
    assert "memory-offset-overwrite" in CATEGORY_EXTRA_KINDS["state-inconsistency"]
    assert "memory-offset-overwrite" in KIND_NOTE
