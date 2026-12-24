"""Tests for the multicall msg.value and permit front-run models and their wiring.

Two classes the ledger did not model before:

* ``multicall-msgvalue-reuse`` -- a router delegatecalls every entry of a
  multicall in the caller's context, so each sub-call sees the full ``msg.value``
  and one payment is credited once per entry.
* ``permit-griefing`` -- a single permit-and-act transaction reverts once a
  front-runner has consumed the public permit nonce, so the victim's action never
  happens.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import CATEGORY_EXTRA_KINDS, KIND_NOTE
from blackheart.invariants.multicall_targets import (
    GuardedMulticallRouter,
    MulticallRouter,
)
from blackheart.invariants.permit_targets import GuardedPermitFlow, PermitFlow
from blackheart.invariants.registry import (
    DIFFERENTIAL_PAIRS,
    TARGET_SPECS,
    make_target,
)

MULTI_INV = "credited-never-exceeds-msgvalue"
PERMIT_INV = "victim-transaction-not-griefed"


def _run(cls, runs=600, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_multicall_breaks_when_vulnerable_and_holds_when_guarded():
    v = _run(MulticallRouter)
    g = _run(GuardedMulticallRouter)
    assert v.failures, "the modelled value reuse must be findable"
    assert all(f.reachable_by_attacker for f in v.failures)
    assert any(f.inv_id == MULTI_INV for f in v.failures)
    assert g.failures == [], "the guarded control must hold"


def test_permit_frontrun_breaks_when_vulnerable_and_holds_when_guarded():
    v = _run(PermitFlow)
    g = _run(GuardedPermitFlow)
    assert v.failures, "the modelled griefing must be findable"
    assert all(f.reachable_by_attacker for f in v.failures)
    assert any(f.inv_id == PERMIT_INV for f in v.failures)
    assert g.failures == [], "the guarded control must hold"


def test_multicall_pairs_differ_only_in_the_credit():
    v = MulticallRouter()
    g = GuardedMulticallRouter()
    assert v._credit_for(100, 3) == 300
    assert g._credit_for(100, 3) == 100
    assert v._credit_for(100, 1) == g._credit_for(100, 1) == 100


def test_permit_pairs_differ_only_in_the_frontrun_effect():
    v = PermitFlow()
    g = GuardedPermitFlow()
    assert v._frontrun_dooms() is True
    assert g._frontrun_dooms() is False
    # A front-run dooms the vulnerable victim and is harmless to the guarded one.
    sv = v.reset()
    v.step(sv, "frontrunPermit", "attacker", {})
    assert sv.blocked is True
    sg = g.reset()
    g.step(sg, "frontrunPermit", "attacker", {})
    assert sg.blocked is False


def test_registered_and_contrasting_through_the_registry():
    cfg = FuzzConfig(runs=500, steps_per_run=10, seed=0)
    for vuln, guard in (("multicall-msgvalue-reuse", "multicall-msgvalue-reuse-guarded"),
                        ("permit-griefing", "permit-griefing-guarded")):
        vr = StatefulFuzzer(make_target(vuln), cfg).run()
        gr = StatefulFuzzer(make_target(guard), cfg).run()
        assert [f for f in vr.failures if f.reachable_by_attacker], vuln
        assert not gr.failures, guard


def test_pairs_are_registered_and_in_the_differential_catalogue():
    names = {s.name for s in TARGET_SPECS}
    assert {"multicall-msgvalue-reuse", "multicall-msgvalue-reuse-guarded",
            "permit-griefing", "permit-griefing-guarded"} <= names
    pairs = {(a, b) for a, b, _ in DIFFERENTIAL_PAIRS}
    assert ("multicall-msgvalue-reuse", "multicall-msgvalue-reuse-guarded") in pairs
    assert ("permit-griefing", "permit-griefing-guarded") in pairs


def test_kinds_are_mapped_to_modelled_categories():
    assert "multicall-msgvalue-reuse" in CATEGORY_EXTRA_KINDS["state-inconsistency"]
    assert "permit-griefing" in CATEGORY_EXTRA_KINDS["denial-of-service"]
    assert "multicall-msgvalue-reuse" in KIND_NOTE
    assert "permit-griefing" in KIND_NOTE
