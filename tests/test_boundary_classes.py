"""Tests for oracle-twap-fallback, signature-domain-collision and reporter-spoof.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.boundary_targets import (
    CrossContractReporterSpoof,
    GuardedCrossContractReporterSpoof,
    GuardedOracleTwapFallback,
    GuardedSignatureDomainCollision,
    OracleTwapFallback,
    SignatureDomainCollision,
)
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_oracle_twap_fallback_is_exploitable_and_guarded_is_not():
    vuln = _run(OracleTwapFallback)
    guard = _run(GuardedOracleTwapFallback)
    assert vuln.failures, "falling back to spot when the TWAP is unavailable must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-overborrow" for f in vuln.failures)
    assert guard.failures == [], "refusing to price without a TWAP must stop the over-borrow"


def test_signature_domain_collision_is_exploitable_and_guarded_is_not():
    vuln = _run(SignatureDomainCollision)
    guard = _run(GuardedSignatureDomainCollision)
    assert vuln.failures, "replaying a signature on a second function must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "signature-used-once" for f in vuln.failures)
    assert guard.failures == [], "a single global nonce must refuse the second function"


def test_reporter_spoof_is_exploitable_and_guarded_is_not():
    vuln = _run(CrossContractReporterSpoof)
    guard = _run(GuardedCrossContractReporterSpoof)
    assert vuln.failures, "registering as the reporter must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-overborrow" for f in vuln.failures)
    assert guard.failures == [], "a gated registration must keep the trusted reporter"


def test_each_pair_differs_only_in_the_control():
    # Oracle fallback: the fallback price is the only difference.
    st = OracleTwapFallback().reset()
    st.twap_ready = False
    st.spot = 10000
    assert OracleTwapFallback()._price(st) == 10000
    assert GuardedOracleTwapFallback()._price(st) == 0
    # Signature domain: per-function dedupe vs a single global nonce.
    vst = SignatureDomainCollision().reset()
    assert SignatureDomainCollision()._already_used(vst, 0) is False
    SignatureDomainCollision()._mark_used(vst, 0)
    assert SignatureDomainCollision()._already_used(vst, 0) is True
    assert SignatureDomainCollision()._already_used(vst, 1) is False
    gst = GuardedSignatureDomainCollision().reset()
    GuardedSignatureDomainCollision()._mark_used(gst, 0)
    assert GuardedSignatureDomainCollision()._already_used(gst, 1) is True
    # Reporter: the registration gate is the only difference.
    assert CrossContractReporterSpoof()._may_register(
        CrossContractReporterSpoof().reset()) is True
    assert GuardedCrossContractReporterSpoof()._may_register(
        GuardedCrossContractReporterSpoof().reset()) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("oracle-twap-fallback", OracleTwapFallback),
        ("signature-domain-collision", SignatureDomainCollision),
        ("reporter-spoof", CrossContractReporterSpoof),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("oracle-twap-fallback", "oracle-twap-fallback-guarded"),
        ("signature-domain-collision", "signature-domain-collision-guarded"),
        ("reporter-spoof", "reporter-spoof-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "oracle-twap-fallback" in cov["unbacked-debt"].targets
    assert "signature-domain-collision" in cov["replay-forgery"].targets
    assert "reporter-spoof" in cov["cross-contract"].targets
