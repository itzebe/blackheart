"""The v4 and AI-oracle pairs break on the vulnerable side, hold on the control."""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.assurance.mutation import certify_exhaustive
from blackheart.invariants import registry

PAIRS = [
    ("v4-unlock-imbalance", "v4-unlock-imbalance-guarded"),
    ("v4-pool-confusion", "v4-pool-confusion-guarded"),
    ("ai-oracle-unbounded", "ai-oracle-unbounded-guarded"),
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


def test_the_unlock_witness_takes_before_it_settles() -> None:
    from blackheart.invariants.v4_ai_targets import V4UnlockImbalance

    cert = certify(V4UnlockImbalance(), CertifyConfig(max_depth=3))
    actions = [s["action"] for s in cert.violations[0]["minimal_sequence"]]
    assert actions == ["lock", "take", "unlock"]
    assert cert.violations[0]["invariant_id"] == "v4:balanced-at-unlock"


def test_the_hook_and_intent_primitives_are_catalogued() -> None:
    from blackheart.manipulation.catalog import BY_ID

    assert "univ4-hook-drain" in BY_ID
    assert "intent-underfill" in BY_ID
