"""Acceptance bar for the two 2026 exploit shapes.

Each new class ships a vulnerable model that must break under *both* a fuzz run
and the bounded-exhaustive certifier (with an attacker-reachable witness), and a
guarded twin that stays clean under the same bound. The two differ in exactly one
method, so the contrast isolates the missing control. The pairs are also asserted
to be registered and to carry a catalogue entry -- the model, its control and the
history cannot drift apart.
"""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.incidents import get
from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.incident_2026_targets import (
    FabricatedCollateral,
    GuardedFabricatedCollateral,
    GuardedWashTradeReward,
    WashTradeReward,
)
from blackheart.invariants.registry import get_spec

PAIRS = [
    ("fabricated-collateral", FabricatedCollateral, GuardedFabricatedCollateral),
    ("wash-trade-reward", WashTradeReward, GuardedWashTradeReward),
]
IDS = [kind for kind, _v, _g in PAIRS]


@pytest.mark.parametrize("kind,vulnerable,guarded", PAIRS, ids=IDS)
def test_the_vulnerable_model_breaks_under_the_fuzzer(kind, vulnerable, guarded) -> None:
    config = FuzzConfig(runs=400, steps_per_run=12, seed=0)
    result = StatefulFuzzer(vulnerable(), config).run()
    assert result.failures, f"{kind} did not break under the fuzz run"


@pytest.mark.parametrize("kind,vulnerable,guarded", PAIRS, ids=IDS)
def test_the_guarded_twin_is_clean_under_the_fuzzer(kind, vulnerable, guarded) -> None:
    config = FuzzConfig(runs=400, steps_per_run=12, seed=0)
    result = StatefulFuzzer(guarded(), config).run()
    assert not result.failures, (
        f"{kind}-guarded broke: {[f.inv_id for f in result.failures]}")


@pytest.mark.parametrize("kind,vulnerable,guarded", PAIRS, ids=IDS)
def test_the_vulnerable_model_breaks_under_the_certifier(kind, vulnerable, guarded) -> None:
    cert = certify(vulnerable(), CertifyConfig(max_depth=3))
    assert cert.violations, cert.verdict_line()
    first = cert.violations[0]
    assert first["reachable_by_attacker"] is True
    declared = {spec.inv_id for spec in vulnerable().invariants()}
    assert first["invariant_id"] in declared
    assert first["minimal_sequence"], "a witness without a sequence is not a witness"


@pytest.mark.parametrize("kind,vulnerable,guarded", PAIRS, ids=IDS)
def test_the_guarded_twin_is_clean_under_the_certifier(kind, vulnerable, guarded) -> None:
    cert = certify(guarded(), CertifyConfig(max_depth=3))
    assert not cert.violations, cert.verdict_line()


@pytest.mark.parametrize("kind,vulnerable,guarded", PAIRS, ids=IDS)
def test_the_control_differs_in_exactly_one_method(kind, vulnerable, guarded) -> None:
    abc_artefacts = {"_abc_impl", "_is_protocol"}
    overridden = {
        name for name in vars(guarded)
        if not (name.startswith("__") and name.endswith("__"))
        and name not in abc_artefacts and name != "name"
    }
    assert len(overridden) == 1, (
        f"{guarded.__name__} overrides {sorted(overridden)}; the contrast must "
        "isolate one method")


@pytest.mark.parametrize("kind,vulnerable,guarded", PAIRS, ids=IDS)
def test_the_pairs_are_registered(kind, vulnerable, guarded) -> None:
    vuln = get_spec(kind)
    ctrl = get_spec(f"{kind}-guarded")
    assert vuln.cls is vulnerable
    assert ctrl.cls is guarded
    assert ctrl.guarded is True


def test_the_2026_incidents_name_their_replay() -> None:
    assert get("drift-2026-fabricated-collateral").target == "fabricated-collateral"
    assert get("drift-2026-fabricated-collateral").guarded == "fabricated-collateral-guarded"
    assert get("drift-2026-wash-trade").target == "wash-trade-reward"
    assert get("drift-2026-wash-trade").guarded == "wash-trade-reward-guarded"
    assert get("moonwell-2026").category == "oracle-manipulation"
