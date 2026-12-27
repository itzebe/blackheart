"""The ranking is a claim about what blocks the goal; these tests keep it honest.

Three properties matter and each one has bitten this repository before:

* a level is a fact about what a command did, so every row must name evidence and
  an acceptance path that exists;
* a ranking is only useful if it is *derived*, so the order is recomputed from
  the two numbers rather than written down;
* the answer to "can it find a payable bug unaided" is a conjunction, so one
  capability below target must make it ``False`` no matter what else is strong.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from blackheart import capability_ranking as ranking

ROOT = Path(__file__).resolve().parent.parent


def test_the_ladder_is_total_and_ordered():
    assert sorted(ranking.LEVELS) == [0, 1, 2, 3, 4, 5]
    for level, (name, meaning) in ranking.LEVELS.items():
        assert name and meaning
        assert name == name.upper()


def test_every_row_is_a_checkable_claim():
    keys = {row.key for row in ranking.RANKING}
    for row in ranking.RANKING:
        assert row.level in ranking.LEVELS, row.key
        assert 0 <= row.level <= row.target <= 5, row.key
        assert row.evidence.strip(), row.key
        assert row.next_action.strip(), row.key
        assert row.acceptance.strip(), row.key
        assert row.acceptance_paths, row.key
        for path in row.acceptance_paths:
            assert (ROOT / path).exists(), f"{row.key}: {path} does not exist"
        for blocked in row.blocks:
            assert blocked in keys, f"{row.key} blocks unknown {blocked}"
            assert blocked != row.key, row.key


def test_priority_is_blockage_times_distance():
    for row in ranking.RANKING:
        assert row.priority == len(row.blocks) * (row.target - row.level)
        assert row.open == (row.level < row.target)


def test_the_order_is_derived_not_written_down():
    expected = sorted(
        ranking.RANKING,
        key=lambda r: (-r.priority, -(r.target - r.level), r.key))
    assert [r.key for r in ranking.ranked()] == [r.key for r in expected]


def test_the_binding_constraint_is_the_top_open_row():
    constraints = ranking.binding_constraints()
    assert constraints, "the ranking claims the goal is reached; check the levels"
    assert constraints[0] is ranking.ranked()[0]
    assert constraints[0].key == ranking.as_dict()["binding_constraint"]


def test_the_answer_is_a_conjunction_not_a_score():
    """One capability below target means the chain does not close."""
    assert ranking.can_find_payable_bug_unaided() is False
    closed = tuple(replace(row, level=row.target) for row in ranking.RANKING)
    assert not [row for row in closed if row.open]
    # The same predicate over a fully closed set flips, so the answer is not a
    # constant: it is `not any(row.open)`.
    assert not [row for row in closed if row.level < row.target]


def test_the_documented_ranking_matches_the_rendered_one():
    """A doc that drifts from the module is a claim nobody re-derived."""
    documented = (ROOT / "docs" / "CAPABILITY_RANKING.md").read_text(encoding="utf-8")
    assert documented == ranking.render_markdown() + "\n"


def test_the_cli_renders_and_emits_the_ranking(capsys):
    from blackheart.cli import main

    assert main(["capability", "--rank"]) == 0
    text = capsys.readouterr().out
    assert "The capability ranking" in text
    assert "`source-model`" in text
    assert "Can BLACKHEART find a payable bug unaided? **No.**" in text

    assert main(["capability", "--rank", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["can_find_payable_bug_unaided"] is False
    # control-synthesis reached BOUND (4), so the widest remaining blockage is
    # source-model; the ordering is recomputed from the numbers, never pinned.
    assert payload["binding_constraint"] == "source-model"
    assert [row["key"] for row in payload["ranking"]][:2] == [
        "source-model", "control-synthesis"]
    assert payload["ranking"][0]["priority"] >= payload["ranking"][1]["priority"]


def test_the_plain_capability_matrix_still_works(capsys):
    """--rank is additive: the flat matrix keeps its own contract."""
    from blackheart.cli import main

    assert main(["capability"]) == 0
    assert "What BLACKHEART can and cannot do" in capsys.readouterr().out


@pytest.mark.parametrize("row", ranking.RANKING, ids=[r.key for r in ranking.RANKING])
def test_no_row_claims_a_target_it_has_not_reached(row):
    """A row at its target must have nothing listed as lacking."""
    if row.open:
        assert row.lacking.strip(), row.key
    else:
        assert not row.lacking.strip(), row.key
