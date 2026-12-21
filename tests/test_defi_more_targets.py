"""Seven money classes: each breaks on the vulnerable side, the control holds.

The pairs are the executable half of the taxonomy rows `token.burn-bypass`,
`defi.harvest-theft`, `defi.lst-withdrawal-queue`, `aa.session-key-expiry`,
`aa.session-key-replay`, `restaking.slashing-bypass` and
`chainabstraction.account-confusion`.
"""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.assurance.mutation import certify_exhaustive
from blackheart.invariants import registry

PAIRS = [
    ("token-burn-bypass", "token-burn-bypass-guarded"),
    ("harvest-unbacked", "harvest-unbacked-guarded"),
    ("lst-queue-bypass", "lst-queue-bypass-guarded"),
    ("session-key-expiry", "session-key-expiry-guarded"),
    ("session-key-replay", "session-key-replay-guarded"),
    ("restaking-slash-bypass", "restaking-slash-bypass-guarded"),
    ("chain-account-confusion", "chain-account-confusion-guarded"),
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


def _first_violation(name: str) -> dict:
    cert = certify(registry.make_target(name), CertifyConfig(max_depth=3))
    assert cert.violations
    return cert.violations[0]


def test_the_burn_witness_lowers_the_supply_without_debiting() -> None:
    violation = _first_violation("token-burn-bypass")
    assert violation["invariant_id"] == "token:burn-debits"
    assert [s["action"] for s in violation["minimal_sequence"]] == ["burn"]
    assert violation["observed"]["total"] < sum(violation["observed"]["balances"].values())


def test_the_harvest_witness_credits_an_unbacked_report() -> None:
    violation = _first_violation("harvest-unbacked")
    assert violation["invariant_id"] == "harvest:assets-backed"
    actions = [s["action"] for s in violation["minimal_sequence"]]
    assert actions[-1] == "report"
    assert violation["observed"]["assets"] > violation["observed"]["received"]


def test_the_queue_witness_serves_a_later_request_first() -> None:
    violation = _first_violation("lst-queue-bypass")
    assert violation["invariant_id"] == "lst:queue-fifo"
    actions = [s["action"] for s in violation["minimal_sequence"]]
    assert actions.count("request") == 2 and actions[-1] == "claim"
    pending = violation["observed"]["pending"]
    served = violation["observed"]["served"]
    assert served and pending and min(seq for seq, _, _ in pending) < max(served)


def test_the_session_key_spends_after_its_expiry() -> None:
    violation = _first_violation("session-key-expiry")
    assert violation["invariant_id"] == "session-key:expires"
    assert [s["action"] for s in violation["minimal_sequence"]] == ["advance", "spend"]
    assert violation["observed"]["last_spend_at"] > violation["observed"]["valid_until"]


def test_the_session_key_replays_one_authorisation() -> None:
    violation = _first_violation("session-key-replay")
    assert violation["invariant_id"] == "session-key:single-use"
    assert [s["action"] for s in violation["minimal_sequence"]] == ["execute", "execute"]
    assert violation["observed"]["executions"] == violation["observed"]["executions"][:1] * 2


def test_the_operator_exits_before_the_slash_lands() -> None:
    violation = _first_violation("restaking-slash-bypass")
    assert violation["invariant_id"] == "restaking:slash-applied"
    actions = [s["action"] for s in violation["minimal_sequence"]]
    assert actions[-1] == "exit" and "report" in actions
    observed = violation["observed"]
    assert observed["exited"] == ["attacker"]
    assert observed["offences"]["attacker"] > observed["slashed"]["attacker"]
    assert observed["withdrawn"]["attacker"] > 0


def test_the_foreign_message_is_credited_here() -> None:
    violation = _first_violation("chain-account-confusion")
    assert violation["invariant_id"] == "chain:account-bound"
    observed = violation["observed"]
    assert observed["credited"]["attacker"] > 0
    assert observed["messages"][1] != 1  # the message was addressed elsewhere


def test_the_guarded_twins_are_not_metamorphic_leads() -> None:
    """A correct twin must not be reported as a relative extraction."""
    from blackheart.metamorphic import LEAD, run_metamorphic
    from blackheart.toolchain.enforce import self_test_authority

    for _, guarded in PAIRS:
        with self_test_authority(guarded):
            result = run_metamorphic(registry.make_target(guarded))
        assert result.verdict != LEAD, (guarded, result.verdict)
