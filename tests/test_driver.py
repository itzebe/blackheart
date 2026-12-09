"""The driver: one composed mission behind an authorization boundary.

The boundary is tested without running an engine: an unauthorized or
out-of-scope target must refuse with zero stages. The composition itself is a
``slow`` test because it runs the real hunt, adversary search and pipeline.
"""

from __future__ import annotations

import json

import pytest

from blackheart.driver import DriverConfig, DriverResult, _decide, run_driver

SOLVENCY = "tests/fixtures/solvency"


def _authorization(scope: str = SOLVENCY) -> dict:
    return {"program": "self-test", "authorized_by": "tests", "scope": [scope]}


def test_an_unauthorized_driver_refuses_before_any_stage(tmp_path):
    result = run_driver(DriverConfig(source=SOLVENCY,
                                     output=str(tmp_path / "driver.json")))

    assert result.decision == "REFUSED"
    assert result.authorized is False
    assert result.stages == []
    assert "authorization" in result.reason
    assert json.loads((tmp_path / "driver.json").read_text())["decision"] == "REFUSED"


def test_an_out_of_scope_target_is_refused_before_any_stage(tmp_path):
    result = run_driver(DriverConfig(
        source=SOLVENCY, output=str(tmp_path / "driver.json"),
        authorization=_authorization("/tmp/elsewhere")))

    assert result.decision == "REFUSED"
    assert result.authorized is True
    assert result.stages == []
    assert "outside the authorized scope" in result.reason


def test_the_decision_prefers_the_bounty_determination():
    result = DriverResult(source=SOLVENCY)
    result.mission = {"payable": {"determination": "POTENTIALLY PAYABLE"}}
    result.hunt = {"status": "NOT_FOUND"}
    assert _decide(result) == "POTENTIALLY PAYABLE"


def test_the_decision_uses_a_reproduced_mission_over_a_not_found_hunt():
    result = DriverResult(source=SOLVENCY)
    result.hunt = {"status": "NOT_FOUND"}
    result.mission = {"status": "REPRODUCED", "payable": None}
    assert _decide(result) == "REPRODUCED"


@pytest.mark.slow
def test_an_authorized_driver_composes_and_writes_one_decision(tmp_path):
    output = tmp_path / "driver.json"
    result = run_driver(DriverConfig(
        source=SOLVENCY, output=str(output),
        authorization=_authorization(), profile="opportunist",
        depth=3, max_sequences=5_000, corpus_sequences=200, random_runs=50,
        strategies=("certify",)))

    assert result.authorized is True
    assert {stage["stage"] for stage in result.stages} == {
        "hunt", "adversary", "mission"}
    assert result.decision in {
        "REPRODUCED", "CONFIRMED", "STRONGLY_SUPPORTED", "VERIFIED",
        "CERTIFIED", "NOT_FOUND"}
    payload = json.loads(output.read_text())
    assert payload["decision"] == result.decision
    assert payload["authorized"] is True
    assert payload["mission"]["status"]
