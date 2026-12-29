"""Acceptance bar: a rendered narrative may not outrun the record it renders.

The claim gate resolves what a sentence *cites*. The other hallucination cites
nothing: a report that uses an outcome word the run never decided --
``MISSION.md`` saying ``CONFIRMED`` over a record that holds
``STRONGLY_SUPPORTED``, or ``PAYABLE`` over ``POTENTIALLY PAYABLE``. That is the
sentence a submission reviewer reads first, so it is the one this gate refuses.

Pinned here, because each is a way the gate could be either useless or a nuisance:

* a stronger or foreign outcome word is refused, and the record's own decision is
  named in the reason;
* the record's own decision is accepted, including a multi-word one
  (``POTENTIALLY PAYABLE`` is not a bare ``PAYABLE``, and ``NOT CONFIRMED`` is the
  absence of a claim, not the claim);
* a cited ``file:line`` that does not exist is refused here too;
* an unreadable record grounds nothing -- a missing record is never a pass;
* a real mission writes a grounded ``MISSION.md`` and records the check.
"""

from __future__ import annotations

import json
from pathlib import Path

from blackheart.grounding import (
    CONTRADICTED_VERDICT,
    UNRESOLVED_CLAIM,
    UNSUPPORTED_VERDICT,
    ground_narrative,
    ground_report_file,
    render_section,
)

RECORD = {
    "status": "STRONGLY_SUPPORTED",
    "finding": {"id": "F-1", "title": "a payout that debits nothing"},
    "payable": {"determination": "POTENTIALLY PAYABLE"},
    "reasons": ["a distinct verifier engine was not established"],
}


def _kinds(report) -> list[str]:
    return [finding.kind for finding in report.findings]


def test_the_records_own_decision_is_grounded():
    report = ground_narrative(
        "The finding is STRONGLY_SUPPORTED and the programme determination is "
        "POTENTIALLY PAYABLE.", RECORD, root=".")
    assert report.ok, report.render()
    assert set(report.words) == {"STRONGLY_SUPPORTED", "POTENTIALLY PAYABLE"}


def test_a_stronger_outcome_is_refused_and_names_the_decision():
    report = ground_narrative("This is CONFIRMED.", RECORD, root=".")
    assert not report.ok
    assert _kinds(report) == [UNSUPPORTED_VERDICT]
    assert report.findings[0].word == "CONFIRMED"


def test_a_fragment_of_a_compound_outcome_is_a_different_claim():
    report = ground_narrative("The programme will pay: PAYABLE.", RECORD, root=".")
    assert not report.ok
    assert _kinds(report) == [CONTRADICTED_VERDICT]
    assert "POTENTIALLY PAYABLE" in report.findings[0].detail


def test_a_negated_outcome_is_not_a_claim():
    report = ground_narrative(
        "REPRODUCED, NOT CONFIRMED: the sequence reproduced but no independent "
        "verifier ran.", RECORD, root=".")
    # REPRODUCED is not in this record either, so the only finding is that word;
    # CONFIRMED must not be read as a claim of confirmation.
    words = {finding.word for finding in report.findings}
    assert "CONFIRMED" not in words, report.render()


def test_an_outcome_word_carried_only_in_a_note_is_not_a_decision():
    record = dict(RECORD, notes=["earlier the engine said CONFIRMED"])
    report = ground_narrative("This is CONFIRMED.", record, root=".")
    assert not report.ok
    assert _kinds(report) == [CONTRADICTED_VERDICT]


def test_a_cited_location_that_does_not_exist_is_refused():
    report = ground_narrative(
        "The defect is at blackheart/no_such_module.py:12 and it is "
        "STRONGLY_SUPPORTED.", RECORD, root=".")
    assert not report.ok
    assert UNRESOLVED_CLAIM in _kinds(report)


def test_an_unreadable_record_grounds_nothing(tmp_path):
    report_path = tmp_path / "REPORT.md"
    report_path.write_text("This is STRONGLY_SUPPORTED.", encoding="utf-8")
    missing = tmp_path / "mission.json"
    report = ground_report_file(report_path, missing, root=str(tmp_path))
    assert not report.ok
    assert _kinds(report) == [UNRESOLVED_CLAIM]


def test_the_section_names_every_unsupported_claim():
    report = ground_narrative("CONFIRMED and PAYABLE.", RECORD, root=".")
    section = render_section(report)
    assert "## Narrative grounding" in section
    assert "CONFIRMED" in section and "PAYABLE" in section
    assert render_section(ground_narrative("STRONGLY_SUPPORTED.", RECORD, root="")) == ""


def test_a_real_mission_records_a_grounded_narrative(tmp_path):
    from blackheart.mission import run_mission
    from blackheart.pipeline import PipelineConfig

    artifacts = run_mission(
        PipelineConfig(source_path="tests/fixtures/solvency",
                       contract_name="VulnerableBank", max_depth=3,
                       write_finding=False, evidence_root=str(tmp_path / "ev")),
        directory=tmp_path)
    payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))
    grounding = payload["narrative_grounding"]
    assert grounding["ok"] is True, grounding
    assert grounding["findings"] == []
    assert "REPRODUCED" in grounding["words"]
    assert "## Narrative grounding" not in artifacts.markdown_path.read_text(
        encoding="utf-8")
