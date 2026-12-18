"""The cached-total invariant.

A protocol that keeps a total next to per-actor records moves one quantity into
both. ``synthesize`` reads that from the model's own write sites -- an operation
that writes ``S := S + X - F`` and then ``F := X`` mirrors the field -- and
asserts ``S == sum(F)`` only when *every* write to ``S`` is such a mirror. A
record write that does not move the total breaks it, which is the
"reset without decrement" bug. A total with a writer the rule cannot read
refuses the derivation, so a two-component total is a gap, never a false
positive.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "cached_total"


def _model(name):
    path = HERE / f"{name}.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    target, report = synthesize(contracts[0])
    return target, report


def test_the_invariant_is_derived_from_the_mirror_not_the_name():
    _, report = _model("VulnerableLedger")
    assert "cached-total:totalDeposited" in report.invariants


def test_a_record_cleared_without_the_total_breaks_it():
    target, _ = _model("VulnerableLedger")
    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"amount": 10}) is True
    assert state["totalDeposited"] == 10
    assert target.step(state, "withdraw", "attacker", {}) is True
    assert state["deposits"]["attacker"] == 0
    assert state["totalDeposited"] == 10  # the record left, the total did not
    cached = [i for i in target.invariants() if i.inv_id.startswith("cached-total:")]
    assert cached and not cached[0].predicate(state)


def test_the_guarded_twin_holds_the_same_invariant():
    target, _ = _model("GuardedLedger")
    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"amount": 10}) is True
    assert target.step(state, "withdraw", "attacker", {}) is True
    assert state["totalDeposited"] == 0
    cached = [i for i in target.invariants() if i.inv_id.startswith("cached-total:")]
    assert cached and all(i.predicate(state) for i in cached)


def test_the_certifier_reports_the_violation_on_the_vulnerable_twin():
    target, _ = _model("VulnerableLedger")
    result = certify(target, CertifyConfig(max_depth=3, max_sequences=20000))
    assert result.broke is True
    assert any(v.get("invariant_id", "").startswith("cached-total:")
               for v in result.violations)


def test_the_certifier_leaves_the_guarded_twin_clean():
    target, _ = _model("GuardedLedger")
    result = certify(target, CertifyConfig(max_depth=3, max_sequences=20000))
    assert result.broke is False
