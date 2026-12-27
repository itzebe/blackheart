"""A benchmark regression gate reports a witness that disappeared, not a new miss."""

from __future__ import annotations

from blackheart.benchmark.corpus import Case, CaseResult, Outcome, Scorecard
from blackheart.benchmark.run import compare_scorecards


def _case(case_id: str = "c1") -> Case:
    return Case(id=case_id, title="case", klass="accounting", contract="C")


def _result(case_id: str, outcome: Outcome) -> CaseResult:
    return CaseResult(_case(case_id), outcome)


def _baseline(**outcomes: str) -> dict:
    return {"results": [{"id": key, "outcome": value}
                        for key, value in outcomes.items()]}


def test_a_lost_hit_is_a_regression():
    regressions = compare_scorecards(
        _baseline(c1="HIT"), Scorecard([_result("c1", Outcome.UNMODELLED)]))
    assert len(regressions) == 1
    assert regressions[0].before == "HIT"
    assert regressions[0].after == "UNMODELLED"
    assert "expected-contract" in regressions[0].reason


def test_a_hit_that_moves_elsewhere_is_a_regression():
    regressions = compare_scorecards(
        _baseline(c1="HIT"), Scorecard([_result("c1", Outcome.HIT_ELSEWHERE)]))
    assert len(regressions) == 1
    assert regressions[0].after == "HIT_ELSEWHERE"


def test_an_elsewhere_witness_that_disappears_is_a_regression():
    regressions = compare_scorecards(
        _baseline(c1="HIT_ELSEWHERE"), Scorecard([_result("c1", Outcome.NO_VIOLATION)]))
    assert len(regressions) == 1
    assert "elsewhere" in regressions[0].reason


def test_a_miss_that_stays_a_miss_is_not_a_regression():
    regressions = compare_scorecards(
        _baseline(c1="UNMODELLED"), Scorecard([_result("c1", Outcome.UNMODELLED)]))
    assert regressions == []


def test_a_miss_that_becomes_a_hit_is_not_a_regression():
    regressions = compare_scorecards(
        _baseline(c1="NO_VIOLATION"), Scorecard([_result("c1", Outcome.HIT)]))
    assert regressions == []


def test_a_new_case_is_not_a_regression():
    regressions = compare_scorecards(
        _baseline(c1="HIT"), Scorecard([_result("c2", Outcome.UNMODELLED)]))
    assert regressions == []
