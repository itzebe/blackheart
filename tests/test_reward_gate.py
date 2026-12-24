"""The reward gate: cash or a documented non-cash reward opens a program; none does not."""

from datetime import datetime, timezone

import pytest

from blackheart.authz import (
    NON_CASH_REWARD_KINDS,
    program_checks_pass,
    reward_established,
)
from blackheart.models import AuthorizationRecord


def _record(**kw):
    base = dict(
        program="fixture",
        platform="self-hosted",
        target_url="https://fixture.example",
        scope_url="https://fixture.example/security",
        checked_at=datetime.now(timezone.utc).isoformat(),
        program_active=True,
        safe_harbor=True,
        poc_required=True,
        nigerian_eligible=True,
        zero_cost=True,
        evidence=["2026-12-24 retrieved the policy"],
        verified=True,
        assets={"https://fixture.example": "AUTHORIZED"},
        asset_classes={"https://fixture.example": "AUTHORIZED"},
    )
    base.update(kw)
    return AuthorizationRecord(**base)


def _reward_blockers(rec):
    ok, blockers = program_checks_pass(rec)
    return [b for b in blockers if "reward" in b]


def test_a_cash_bounty_passes_as_before():
    ok, blockers = program_checks_pass(_record(payout_feasible=True))
    assert ok, blockers


def test_an_explicit_cash_kind_passes():
    assert reward_established(_record(payout_feasible=True, reward_kind="cash"))


@pytest.mark.parametrize("kind", sorted(NON_CASH_REWARD_KINDS))
def test_a_documented_non_cash_reward_opens_the_program(kind):
    """Swag / hall of fame / access are real rewards; they used to be refused."""
    rec = _record(payout_feasible=False, reward_kind=kind)
    assert reward_established(rec)
    ok, blockers = program_checks_pass(rec)
    assert ok, blockers


def test_no_reward_stays_blocked():
    rec = _record(payout_feasible=False, reward_kind="none")
    assert not reward_established(rec)
    assert _reward_blockers(rec)


def test_an_unrecorded_reward_stays_blocked():
    rec = _record(payout_feasible=None, reward_kind=None)
    assert not reward_established(rec)
    assert _reward_blockers(rec)


def test_an_unrecognised_kind_fails_closed():
    """A typo must not open the gate."""
    assert not reward_established(_record(payout_feasible=False, reward_kind="bounty"))


def test_the_blocker_names_the_remedy():
    _ok, blockers = program_checks_pass(_record(payout_feasible=None))
    text = " ".join(blockers)
    assert "reward_kind" in text and "payout_feasible" in text
