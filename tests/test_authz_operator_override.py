"""The safe-harbor gate stays closed except for an EXPLICIT operator override.

A program that publishes no safe-harbor clause (and warns of legal risk) may be
tested only when the operator records a non-empty risk-acceptance declaration.
``operator_risk_accepted`` alone, or an empty declaration, must still fail closed,
and the override must not bypass any other program check.
"""

from blackheart.authz import authorize_active_testing, program_checks_pass
from blackheart.models import AuthorizationRecord


def _record(**over):
    base = dict(
        program="p",
        platform="x",
        target_url="https://t.example",
        scope_url="https://s.example",
        program_active=True,
        safe_harbor=None,
        zero_cost=True,
        nigerian_eligible=True,
        payout_feasible=True,
        verified=True,
        evidence=["dated scope"],
        asset_classes={"t.example": "AUTHORIZED"},
    )
    base.update(over)
    return AuthorizationRecord(**base)


def test_safe_harbor_absent_fails_closed():
    ok, blockers = program_checks_pass(_record())
    assert not ok
    assert any("safe_harbor" in b for b in blockers)


def test_override_without_declaration_still_fails_closed():
    ok, blockers = program_checks_pass(_record(operator_risk_accepted=True))
    assert not ok
    assert any("safe_harbor" in b for b in blockers)


def test_override_with_declaration_passes_the_program_checks():
    ok, blockers = program_checks_pass(
        _record(operator_risk_accepted=True, operator_declaration="I accept the risk")
    )
    assert ok, blockers


def test_assert_authorized_accepts_the_operator_override():
    rec = _record(operator_risk_accepted=True, operator_declaration="I accept the risk")
    authorize_active_testing(rec, "t.example")  # must not raise


def test_override_does_not_bypass_other_program_checks():
    ok, blockers = program_checks_pass(
        _record(
            operator_risk_accepted=True,
            operator_declaration="ok",
            program_active=False,
        )
    )
    assert not ok
    assert any("program_active" in b for b in blockers)
