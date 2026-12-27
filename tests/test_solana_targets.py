"""Solana / Token-2022 account classes: vulnerable breaks, control holds."""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.assurance.mutation import certify_exhaustive
from blackheart.invariants import registry

PAIRS = [
    ("solana-pda-unchecked", "solana-pda-unchecked-guarded"),
    ("solana-account-confusion", "solana-account-confusion-guarded"),
    ("solana-cpi-accounts", "solana-cpi-accounts-guarded"),
    ("token2022-confidential", "token2022-confidential-guarded"),
]


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_registered_as_differential_pairs(vuln: str, guarded: str) -> None:
    assert (vuln, guarded) in set(registry.differential_pairs())


@pytest.mark.parametrize("vuln,guarded", PAIRS)
def test_vulnerable_breaks_and_the_guarded_twin_holds(vuln: str, guarded: str) -> None:
    cert = certify(registry.make_target(vuln), CertifyConfig(max_depth=3))
    assert cert.violations
    assert all(v["reachable_by_attacker"] for v in cert.violations)
    assert certify_exhaustive(registry.make_target(vuln), max_depth=3).proven is True
    target = registry.make_target(guarded)
    assert certify(target, CertifyConfig(max_depth=3)).violations == []
    assert certify_exhaustive(target, max_depth=3).proven is False


def _first(name: str) -> dict:
    cert = certify(registry.make_target(name), CertifyConfig(max_depth=3))
    assert cert.violations
    return cert.violations[0]


def test_the_pda_witness_writes_an_account_the_program_did_not_derive() -> None:
    violation = _first("solana-pda-unchecked")
    assert violation["invariant_id"] == "pda:account-bound"
    actions = [s["action"] for s in violation["minimal_sequence"]]
    assert actions == ["write", "claim"]
    assert violation["observed"]["written"] != ["vault_pda"]
    assert violation["economic"]["attacker_profit"] > 0


def test_the_type_confusion_witness_pays_a_user_score() -> None:
    violation = _first("solana-account-confusion")
    assert violation["invariant_id"] == "account:type-tagged"
    assert [s["action"] for s in violation["minimal_sequence"]] == ["create", "claim"]
    assert violation["economic"]["attacker_profit"] > 0


def test_the_cpi_witness_debits_a_third_partys_account() -> None:
    violation = _first("solana-cpi-accounts")
    assert violation["invariant_id"] == "cpi:accounts-bound"
    step = violation["minimal_sequence"][0]
    assert step["params"]["source"] == "victim"
    assert violation["economic"]["attacker_profit"] > 0


def test_the_confidential_witness_records_a_plaintext_amount() -> None:
    violation = _first("token2022-confidential")
    assert violation["invariant_id"] == "token2022:amount-confidential"
    assert violation["observed"]["plaintext_amounts"] == 1
    assert violation["observed"]["commitments"] == 1


def test_the_guarded_twins_are_not_metamorphic_leads() -> None:
    from blackheart.metamorphic import LEAD, run_metamorphic
    from blackheart.toolchain.enforce import self_test_authority

    for _, guarded in PAIRS:
        with self_test_authority(guarded):
            result = run_metamorphic(registry.make_target(guarded))
        assert result.verdict != LEAD, (guarded, result.verdict)
