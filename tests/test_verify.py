"""Tests for the independent verifier and the seven quality gates."""

from __future__ import annotations

from blackheart.models import Classification, Finding, GateStatus
from blackheart.verify import IndependentVerifier, VerificationContext


def _finding() -> Finding:
    return Finding(finding_id="f:1", title="candidate", target="t")


def _ctx(**overrides) -> VerificationContext:
    base = dict(
        in_scope=True,
        scope_reference="scope#1",
        protection_exists=False,
        behavior_intentional=False,
        duplicate_known=False,
        attacker_controls_input=True,
        reachable=True,
        measurable_impact=True,
        reproduce=lambda: True,
        evidence_ids=["ev-1"],
    )
    base.update(overrides)
    return VerificationContext(**base)


def test_all_gates_pass_is_confirmed():
    result = IndependentVerifier().verify(_finding(), _ctx())
    assert result.classification == Classification.CONFIRMED
    assert all(g.status == GateStatus.PASS for g in result.gates)


def test_unreproducible_finding_is_not_confirmed():
    result = IndependentVerifier().verify(_finding(), _ctx(reproduce=lambda: False))
    assert result.classification != Classification.CONFIRMED


def test_reproduction_that_raises_is_not_reproduction():
    def boom():
        raise RuntimeError("poc failed to run")

    result = IndependentVerifier().verify(_finding(), _ctx(reproduce=boom))
    assert result.classification != Classification.CONFIRMED
    gate4 = [g for g in result.gates if g.gate == 4][0]
    assert gate4.status == GateStatus.FAIL


def test_existing_protection_blocks_the_finding():
    result = IndependentVerifier().verify(_finding(), _ctx(protection_exists=True))
    assert result.classification != Classification.CONFIRMED
    gate3 = [g for g in result.gates if g.gate == 3][0]
    assert gate3.status == GateStatus.FAIL


def test_out_of_scope_finding_is_classified_out_of_scope():
    result = IndependentVerifier().verify(_finding(), _ctx(in_scope=False))
    assert result.classification == Classification.OUT_OF_SCOPE


def test_duplicate_is_classified():
    result = IndependentVerifier().verify(_finding(), _ctx(duplicate_known=True))
    assert result.classification == Classification.DUPLICATE_OR_KNOWN


def test_intentional_behaviour_is_informational():
    result = IndependentVerifier().verify(_finding(), _ctx(behavior_intentional=True))
    assert result.classification == Classification.INFORMATIONAL


def test_unreachable_and_uncontrolled_is_false_positive():
    result = IndependentVerifier().verify(
        _finding(), _ctx(reachable=False, attacker_controls_input=False)
    )
    assert result.classification == Classification.FALSE_POSITIVE


def test_unknown_gate_blocks_confirmed():
    result = IndependentVerifier().verify(_finding(), _ctx(measurable_impact=None))
    assert result.classification != Classification.CONFIRMED
    assert any(g.status == GateStatus.UNKNOWN for g in result.gates)


def test_finding_gates_pass_requires_seven_passes():
    finding = _finding()
    IndependentVerifier().verify(finding, _ctx())
    assert finding.gates_pass()
