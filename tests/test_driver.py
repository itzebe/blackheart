"""The driver: one composed mission behind an authorization boundary.

The boundary is tested without running an engine: an unauthorized or
out-of-scope target must refuse with zero stages. The composition itself is a
``slow`` test because it runs the real hunt, adversary search and pipeline.
"""

from __future__ import annotations

import json

import pytest

from blackheart.driver import DriverConfig, DriverResult, _decide, run_driver
from blackheart.pipeline import PipelineConfig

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


def test_the_driver_reads_the_policy_document_instead_of_retyping_it(tmp_path):
    """A driver run is priced against the same policy a mission is.

    ``--policy-url`` names the official policy; the record is built from the
    document's own text and hash, and its headings become the Gate-B citation.
    Without a policy it must stay empty, so no run is priced against a guess.
    """
    from blackheart.driver import _resolve_program

    policy = tmp_path / "policy.txt"
    policy.write_text("""Acme Labs
Rewards
Critical 50000
High 10000
Medium 2000
Low 500
In scope
- Vault
Out of scope
- Legacy vault
Proof of concept required
Every submission must include a working proof of concept.
""", encoding="utf-8")

    config = DriverConfig(source="src", policy_source=str(policy),
                          authorization=_authorization(),
                          severity="high")
    program = _resolve_program(config)
    assert program["policy_url"] == str(policy)
    assert program["policy_revision"].startswith("sha256:")
    assert program["retrieved_at"]
    assert "- Vault" in program["policy_text"]
    assert program["severity"] == "high"

    explicit = {"program": "Other", "policy_text": "Rewards High 1"}
    assert _resolve_program(DriverConfig(source="src", program=explicit,
                                         policy_source=str(policy))) is explicit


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


def test_the_driver_composes_like_the_mission_it_wraps():
    """`mission` composes a target's link closure by default.

    A driver whose own mission modelled one contract in isolation would reach a
    weaker determination than the command it wraps, so the default must match.
    """
    assert DriverConfig(source="x").protocol is True
    assert DriverConfig(source="x").to_dict()["protocol"] is True
    assert DriverConfig(source="x", protocol=False).to_dict()["protocol"] is False
    assert PipelineConfig(source_path="x").protocol is False  # the pipeline default


def test_the_mission_stage_carries_the_drivers_composition_choice(tmp_path):
    """The composed mission is built with ``protocol=config.protocol``."""
    seen: dict = {}

    def fake_mission(config, **kwargs):
        seen["protocol"] = config.protocol
        raise RuntimeError("stop after the mission is built")

    result = run_driver(
        DriverConfig(source=SOLVENCY, authorization=_authorization(),
                     protocol=False, output=str(tmp_path / "d.json"),
                     depth=1, max_sequences=50, corpus_sequences=10,
                     random_runs=1, strategies=("certify",)),
        mission_fn=fake_mission)
    assert result.authorized is True
    assert seen["protocol"] is False


def test_the_mission_stage_is_charged_its_own_budget_not_the_hunts(tmp_path):
    """B7: the driver must not under-report relative to the command it wraps.

    ``--max-sequences`` bounds the hunt and the adversary search; the mission's
    bounded-exhaustive search is a different budget with its own default. Using
    the hunt's 200k made the driver report INCOMPLETE/UNRESOLVED on the solvency
    fixture where `mission` itself finds the witness at 1M.
    """
    seen: dict = {}

    def fake_mission(config, **kwargs):
        seen["certify"] = config.certify_max_sequences
        raise RuntimeError("stop after the mission is built")

    run_driver(
        DriverConfig(source=SOLVENCY, authorization=_authorization(),
                     output=str(tmp_path / "d.json"), depth=1,
                     max_sequences=50, corpus_sequences=10, random_runs=1,
                     strategies=("certify",)),
        mission_fn=fake_mission)
    assert seen["certify"] == 1_000_000
    assert seen["certify"] != DriverConfig(source="x").max_sequences


def test_the_mission_stage_resolves_a_program_name_corpus(tmp_path):
    """B7: ``--known-issues NAME`` reached the gate as a bare string.

    The gate called ``corpus.match`` on it, the driver swallowed the
    ``AttributeError`` as a failed stage, and no determination was ever reached.
    A reference and an already-loaded corpus must both arrive as a corpus.
    """
    from blackheart.program_intel import KnownIssueCorpus, corpus_path_for

    corpus = KnownIssueCorpus(program="acme")
    corpus.add_text("## Known issues\n\n- L-01 no event on setOwner.\n")
    corpus.save(corpus_path_for("acme", root=str(tmp_path / "corpora")))

    seen: dict = {}

    def fake_mission(config, **kwargs):
        seen["corpus"] = kwargs.get("corpus")
        raise RuntimeError("stop after the mission is built")

    run_driver(
        DriverConfig(source=SOLVENCY, authorization=_authorization(),
                     output=str(tmp_path / "d.json"), depth=1,
                     max_sequences=50, corpus_sequences=10, random_runs=1,
                     strategies=("certify",), known_issues="acme",
                     known_issues_root=str(tmp_path / "corpora")),
        mission_fn=fake_mission)
    corpus_arg = seen["corpus"]
    assert corpus_arg is not None
    assert hasattr(corpus_arg, "match"), type(corpus_arg)
    assert corpus_arg.issues, "the corpus did not load"
