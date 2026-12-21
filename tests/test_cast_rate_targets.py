"""The cast and LST pairs break on the vulnerable side and hold on the control."""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.assurance.mutation import certify_exhaustive
from blackheart.invariants import registry

PAIRS = [
    ("cast-truncated-limit", "cast-truncated-limit-guarded"),
    ("lst-stale-exchange-rate", "lst-stale-exchange-rate-guarded"),
]


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_registered_as_differential_pairs(vuln: str, guarded: str) -> None:
    assert (vuln, guarded) in set(registry.differential_pairs())


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_vulnerable_breaks_for_the_attacker(vuln: str, guarded: str) -> None:
    cert = certify(registry.make_target(vuln), CertifyConfig(max_depth=3))
    assert cert.violations
    assert all(v["reachable_by_attacker"] for v in cert.violations)


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_guarded_holds_under_both_certifiers(vuln: str, guarded: str) -> None:
    target = registry.make_target(guarded)
    assert certify(target, CertifyConfig(max_depth=3)).violations == []
    assert certify_exhaustive(target, max_depth=3).proven is False


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_exhaustive_also_breaks_the_vulnerable(vuln: str, guarded: str) -> None:
    assert certify_exhaustive(registry.make_target(vuln), max_depth=3).proven is True


def test_the_lst_loss_is_paid_to_the_first_leaver() -> None:
    """The witness is stake -> loss report -> redeem, and the redeemer gains."""
    from blackheart.invariants.cast_rate_targets import StaleRateRedeem

    cert = certify(StaleRateRedeem(), CertifyConfig(max_depth=3))
    violation = cert.violations[0]
    assert violation["invariant_id"] == "lst:exchange-rate"
    actions = [step["action"] for step in violation["minimal_sequence"]]
    assert actions == ["stake", "report_loss", "redeem"]
    assert violation["economic"]["attacker_profit"] > 0
