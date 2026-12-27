"""Continuous learning: re-derive when the ledger moved, and record the change."""

from __future__ import annotations

from blackheart.findings import FindingRecord, FindingRepository
from blackheart.learning.bounty import loop
from blackheart.scoreboard import Scoreboard

STRATEGIES = ("exhaustive", "directed", "random")


def _ledger(tmp_path, decisions):
    repo = FindingRepository(tmp_path / "findings")
    for i, _ in enumerate(decisions):
        repo.add(FindingRecord(finding_id=f"f{i}", title=f"reentrancy {i}",
                               target="V.sol", category="reentrancy"))
    board = Scoreboard(tmp_path / "scoreboard")
    for i, decision in enumerate(decisions):
        board.record(f"f{i}", "acme", decision)
    return list(board.events()), list(repo.all())


def test_an_unchanged_ledger_derives_nothing_the_second_time(tmp_path):
    events, records = _ledger(tmp_path, ["PAID", "ACCEPTED", "REJECTED"])
    first = loop(events, records, path=tmp_path / "l.json", configured=STRATEGIES)
    assert first.ran and first.decided == 3
    second = loop(events, records, path=tmp_path / "l.json", configured=STRATEGIES)
    assert second.ran is False
    assert "has not changed" in second.reason
    assert second.changed == ()


def test_a_rewritten_ledger_with_the_same_count_is_seen(tmp_path):
    """A decision that flips keeps the row count, so the digest is over content."""
    events, records = _ledger(tmp_path, ["SUBMITTED", "SUBMITTED", "SUBMITTED"])
    first = loop(events, records, path=tmp_path / "l.json", configured=STRATEGIES)
    assert first.ran and first.decided == 0
    decided_events, _ = _ledger(tmp_path / "second", ["PAID", "ACCEPTED", "PAID"])
    second = loop(decided_events, records, path=tmp_path / "l.json",
                  configured=STRATEGIES)
    assert second.ran is True
    assert second.decided == 3
    assert any("class prior reentrancy" in line for line in second.changed)


def test_each_derivation_is_appended_to_a_chained_history(tmp_path):
    events, records = _ledger(tmp_path, ["PAID", "ACCEPTED", "PAID"])
    history = tmp_path / "h.log"
    loop(events, records, path=tmp_path / "l.json", history=history,
         configured=STRATEGIES)
    assert history.exists() and history.read_text().strip()
    more, _ = _ledger(tmp_path / "b", ["PAID", "PAID", "PAID", "ACCEPTED"])
    loop(more, records, path=tmp_path / "l.json", history=history,
         configured=STRATEGIES)
    assert len(history.read_text().strip().splitlines()) == 2


def test_the_loop_never_moves_anything_on_thin_evidence(tmp_path):
    events, records = _ledger(tmp_path, ["PAID"])
    turn = loop(events, records, path=tmp_path / "l.json", configured=STRATEGIES)
    assert turn.ran is True
    assert turn.changed == ()
    assert "too thin" in turn.reason
    assert turn.lessons.strategy_order(STRATEGIES) == STRATEGIES
