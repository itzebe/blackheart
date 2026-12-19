"""What a bounty outcome teaches, and what it must refuse to teach.

The load-bearing rules: an undecided submission is a denominator and never
evidence; an event with no finding is reported and not counted; thin evidence
moves nothing; a duplicate crowds one program and not the class; and a learned
order can only reorder.
"""

from __future__ import annotations

import json

from blackheart.findings import FindingRecord
from blackheart.learning.bounty import (
    MIN_OBSERVATIONS,
    BountyLessons,
    learn,
    learned_strategy_order,
    load_lessons,
    write_lessons,
)
from blackheart.scoreboard import OutcomeEvent


def _record(finding_id: str, category: str = "reentrancy",
            target: str = "Vault.sol") -> FindingRecord:
    return FindingRecord(finding_id=finding_id, title=finding_id,
                         target=target, category=category)


def _event(finding_id: str, event: str, program: str = "acme", **kw) -> OutcomeEvent:
    return OutcomeEvent(finding_id=finding_id, program=program, event=event, **kw)


def _decided(finding_id: str, outcome: str, category: str, program: str = "acme"):
    return learn([_event(finding_id, outcome, program)],
                 [_record(finding_id, category)])


def test_an_undecided_submission_is_a_denominator_not_evidence():
    lessons = _decided("f1", "SUBMITTED", "reentrancy")
    tally = lessons.by_category[0]
    assert tally.submitted == 1
    assert tally.decided == 0
    assert tally.acceptance_rate is None          # never 0%
    assert tally.provisional
    assert lessons.class_prior() == {"reentrancy": 1.0}


def test_an_event_with_no_finding_is_reported_and_not_counted():
    lessons = learn([_event("ghost", "PAID", amount=5000.0)],
                    [_record("f1")])
    assert lessons.observations == ()
    assert lessons.unattributed == (("ghost", "no finding record with that id"),)
    assert lessons.by_category == ()


def test_paid_outranks_accepted_and_the_prior_is_bounded():
    findings = [_record(f"f{i}", "reentrancy") for i in range(4)]
    events = [_event("f0", "PAID", amount=1000.0), _event("f1", "ACCEPTED"),
              _event("f2", "REJECTED", note="not a vulnerability"),
              _event("f3", "INFORMATIONAL")]
    lessons = learn(events, findings)
    tally = lessons.by_category[0]
    assert (tally.paid, tally.accepted, tally.rejected) == (1, 1, 1)
    assert tally.acceptance_rate == 0.5
    prior = lessons.class_prior()["reentrancy"]
    assert 0.5 <= prior <= 2.0 and prior == 1.25


def test_thin_evidence_moves_nothing():
    findings = [_record(f"f{i}", "oracle-manipulation") for i in range(2)]
    events = [_event("f0", "PAID"), _event("f1", "PAID")]
    lessons = learn(events, findings)
    assert lessons.by_category[0].decided == MIN_OBSERVATIONS - 1
    assert lessons.class_prior()["oracle-manipulation"] == 1.0


def test_a_duplicate_crowds_the_program_not_the_class():
    findings = [_record(f"f{i}", "reentrancy") for i in range(3)]
    events = [_event("f0", "DUPLICATE", "acme"), _event("f1", "PAID", "acme"),
              _event("f2", "PAID", "other")]
    lessons = learn(events, findings)
    assert lessons.crowded == (("acme", "reentrancy"),)
    global_prior = lessons.class_prior()["reentrancy"]
    assert lessons.program_prior("acme")["reentrancy"] < global_prior
    assert lessons.program_prior("other")["reentrancy"] == global_prior


def test_a_disproving_rejection_is_kept_as_a_negative():
    lessons = learn([_event("f1", "REJECTED", note="Out of scope for this program")],
                    [_record("f1", "reentrancy")])
    assert lessons.observations[0].disproven


def test_the_learned_order_only_reorders_and_never_drops():
    findings = [_record(f"f{i}", "reentrancy") for i in range(3)]
    events = [_event("f0", "PAID"), _event("f1", "PAID"), _event("f2", "PAID")]
    # Attribute the strategy by hand: the finding record has no strategy field,
    # so the join names the outcome, not the search that produced it.
    for record in findings:
        object.__setattr__(record, "strategy", "guided")
    lessons = learn(events, findings)
    configured = ("oracles", "exhaustive", "adaptive", "guided", "corpus", "random")
    order = lessons.strategy_order(configured)
    assert set(order) == set(configured)
    assert order[0] == "guided"


def test_a_written_lesson_set_round_trips_and_an_absent_one_changes_nothing(tmp_path):
    path = tmp_path / "lessons.json"
    findings = [_record(f"f{i}", "reentrancy") for i in range(3)]
    events = [_event("f0", "PAID"), _event("f1", "PAID"), _event("f2", "PAID")]
    for record in findings:
        object.__setattr__(record, "strategy", "corpus")
    lessons = learn(events, findings)
    write_lessons(lessons, path, ("oracles", "corpus"))
    loaded = load_lessons(path)
    assert loaded.class_prior() == lessons.class_prior()
    assert learned_strategy_order.__module__  # sanity: importable
    import os
    os.environ["BLACKHEART_BOUNTY_LESSONS"] = str(path)
    try:
        assert learned_strategy_order(("oracles", "corpus")) == ("corpus", "oracles")
    finally:
        del os.environ["BLACKHEART_BOUNTY_LESSONS"]
    assert learned_strategy_order(("oracles", "corpus")) == ("oracles", "corpus")


def test_an_empty_ledger_teaches_nothing_and_says_so():
    lessons = learn([], [])
    assert lessons == BountyLessons()
    assert "not a zero rate" in lessons.render()
    assert json.loads(json.dumps(lessons.to_dict()))["decided"] == 0


def test_an_accepted_class_ranks_above_an_untried_one(tmp_path, monkeypatch):
    """The prior reaches the hypothesis ranking, which is what makes it useful."""
    from blackheart.hypothesis import _evidence_quality

    path = tmp_path / "lessons.json"
    findings = [_record(f"f{i}", "reentrancy") for i in range(3)]
    events = [_event(f"f{i}", "PAID") for i in range(3)]
    write_lessons(learn(events, findings), path)
    monkeypatch.setenv("BLACKHEART_BOUNTY_LESSONS", str(path))
    paid = _evidence_quality("reentrancy", "Vault.sol", None)
    untried = _evidence_quality("no-such-class", "Vault.sol", None)
    assert paid > untried
    assert paid <= 1.0          # the prior reorders, it never inflates the ceiling
