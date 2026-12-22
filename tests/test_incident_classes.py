"""Tests for the live incident-class ledger and the unvalidated-parameter model.

Two things are asserted, and they are the two halves of "widen the classes":

1. **The taxonomy is measured against reality.** Every technique in the recorded
   live incident corpus (~1.4k dated records) gets a disposition: modelled, a
   vocabulary gap, or a declared out-of-scope class. Nothing may be
   ``UNCLASSIFIED``, and a technique nobody can place must fail closed.
2. **The largest in-scope shape in that corpus has an executable model.** The
   unvalidated risk parameter breaks its invariant on the vulnerable twin and
   holds on the guarded one.
"""

from __future__ import annotations

import json
from pathlib import Path


from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.param_targets import (
    CollateralMarket,
    GuardedCollateralMarket,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, TARGET_SPECS, make_target
from blackheart.lessons.incident_classes import (
    MODELLED,
    NOT_A_CONTRACT_MODEL,
    UNCLASSIFIED,
    VOCABULARY_GAP,
    classify_technique,
    ledger,
    read_ledger,
)

FIXTURE = Path(__file__).parent.parent / "blackheart" / "taxonomy" / "data" / \
    "incidents_techniques.json"
INV = "debt-covered-by-collateral"


def _recorded() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


# -- the ledger ------------------------------------------------------------- #

def test_every_recorded_technique_is_placed():
    """The live corpus is the acceptance bar: nothing may be unclassified."""
    fixture = _recorded()
    records = [{"technique": t, "amount": 0} for t, n in fixture["techniques"].items()
               for _ in range(n)]
    report = ledger(records)
    assert report.incidents == len(records)
    assert report.unclassified == (), (
        "a technique nobody can place is a gap: "
        f"{[r.technique for r in report.unclassified]}")
    assert report.mass(MODELLED) > report.mass(NOT_A_CONTRACT_MODEL), (
        "most real incidents must land on a class the engine can break")


def test_an_off_chain_technique_is_declared_not_modelled():
    """"Key leaked via infrastructure" is a stolen key, not source disclosure."""
    disposition, category, reason = classify_technique("Key Leaked via Infrastructure")
    assert disposition == NOT_A_CONTRACT_MODEL
    assert category == ""
    assert "leak" in reason or "key" in reason


def test_a_contract_shaped_unknown_is_a_vocabulary_gap_not_a_model():
    """A class we own, phrased in words we lack, is a code fix -- not a new model."""
    disposition, category, reason = classify_technique("Zorblax Fee Reindexing")
    assert disposition == VOCABULARY_GAP
    assert category == ""
    assert "signal table" in reason


def test_an_unplaceable_technique_fails_closed():
    """No disposition is the fail-closed state, never a silent pass."""
    disposition, category, _ = classify_technique("Glorp")
    assert disposition == UNCLASSIFIED
    assert category == ""
    report = ledger([{"technique": "Glorp"}])
    assert [r.technique for r in report.unclassified] == ["Glorp"]
    assert report.to_dict()["unclassified"] == ["Glorp"]


def test_the_dispositions_are_mutually_exclusive_and_total():
    techniques = list(_recorded()["techniques"])
    for technique in techniques:
        disposition, category, _ = classify_technique(technique)
        assert disposition in (MODELLED, VOCABULARY_GAP, NOT_A_CONTRACT_MODEL,
                               UNCLASSIFIED)
        assert bool(category) == (disposition == MODELLED)


def test_an_unreadable_feed_is_unavailable_not_an_empty_ledger(tmp_path):
    """A feed that cannot be read says so; it is never "nothing to report"."""
    report = read_ledger("https://example.invalid/hacks", cache_dir=tmp_path,
                         offline=True)
    assert report.unavailable
    assert report.rows == []
    assert report.to_dict()["unavailable"]


# -- the model -------------------------------------------------------------- #

def _run(cls, runs=400, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_breaks_when_vulnerable_and_holds_when_guarded():
    v = _run(CollateralMarket)
    g = _run(GuardedCollateralMarket)
    assert any(f.inv_id == INV for f in v.failures), f"expected {INV!r} to break"
    assert g.failures == [], "the guarded control must hold"


def test_the_pair_differs_only_in_the_factor_bound():
    v = CollateralMarket()
    g = GuardedCollateralMarket()
    st_v, st_g = v.reset(), g.reset()
    assert v._set_factor(st_v, 20_000) is True
    assert st_v.factor == 20_000
    assert g._set_factor(st_g, 20_000) is False
    assert st_g.factor == 5_000
    assert g._set_factor(st_g, 8_000) is True
    assert st_g.factor == 8_000


def test_an_over_factor_borrow_is_the_violation():
    """The borrower is unprivileged; the factor is set by the ordinary operator."""
    t = CollateralMarket()
    st = t.reset()
    t.step(st, "set_factor", "operator", {"factor": 20_000})
    t.step(st, "deposit", "attacker", {"amount": 1_000})
    t.step(st, "borrow", "attacker", {"amount": 2_000})
    assert st.debt["attacker"] == 2_000
    assert not all(inv.holds(st) for inv in t.invariants())


def test_registered_and_in_the_differential_catalogue():
    names = {s.name for s in TARGET_SPECS}
    assert {"param-unvalidated", "param-unvalidated-guarded"} <= names
    assert any(a == "param-unvalidated" and b == "param-unvalidated-guarded"
               for a, b, _ in DIFFERENTIAL_PAIRS)
    cfg = FuzzConfig(runs=300, steps_per_run=10, seed=0)
    vr = StatefulFuzzer(make_target("param-unvalidated"), cfg).run()
    gr = StatefulFuzzer(make_target("param-unvalidated-guarded"), cfg).run()
    assert [f for f in vr.failures if f.reachable_by_attacker]
    assert not gr.failures


def test_the_class_ledger_still_models_every_category():
    from blackheart.invariants.coverage import Coverage

    report = coverage_report()
    assert all(row.coverage is Coverage.MODELLED for row in report), (
        "an unmodelled category is invisible to every search strategy")


def test_the_kind_is_named_under_a_category():
    from blackheart.invariants.coverage import CATEGORY_EXTRA_KINDS

    assert "param-unvalidated" in CATEGORY_EXTRA_KINDS["unbacked-debt"]
