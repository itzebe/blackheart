"""The brain knows the cross-user instrument, directs a live target to it, and learns.

The brain's completeness claim is that every engine the repository declares is
classified, and a live product is not a source model -- so the instrument is
named, the handoff is an explicit next action, and every run lands in the same
outcome ledger the brain prices its options with.
"""

from __future__ import annotations

from types import SimpleNamespace

from blackheart.aihunt import CrossUserResult, Evidence
from blackheart.brain.deliberate import think
from blackheart.brain.inventory import INSTRUMENT, check, inventory
from blackheart.brain.ledger import OutcomeLedger
from blackheart.brain.options import NOT_OPTIONS
from blackheart.cli import _record_probe
from blackheart.semantics import distinct_semantics, semantics_of


def _row(name: str):
    rows, _ = inventory()
    return next((r for r in rows if r.name == name), None)


def test_aihunt_is_a_classified_instrument_not_a_priced_option() -> None:
    row = _row("aihunt")
    assert row is not None and row.role == INSTRUMENT
    assert "cross-user" in row.detail
    assert check() == [], check()
    assert "aihunt" in NOT_OPTIONS
    assert "two credentials" in NOT_OPTIONS["aihunt"]


def test_its_semantics_family_is_independent_of_the_model_engines() -> None:
    assert semantics_of("aihunt") == "http-client"
    assert distinct_semantics("aihunt", "bounded-exhaustive") is True
    assert distinct_semantics("aihunt", "web-browser") is True


def test_a_live_target_is_handed_to_the_instrument(tmp_path) -> None:
    result = think("https://ai.example.test/api",
                   ledger=OutcomeLedger(tmp_path / "outcomes.jsonl"))
    assert result.status == "BLOCKED"
    assert result.next_action["command"].startswith("blackheart aihunt")
    assert "aihunt" in result.next_action["then"]
    assert any("live" in line for line in result.trace)


def test_a_probe_is_recorded_in_the_brain_ledger(tmp_path, monkeypatch) -> None:
    path = tmp_path / "outcomes.jsonl"
    monkeypatch.setenv("BLACKHEART_BRAIN_LEDGER", str(path))
    plan = SimpleNamespace(
        base_url="https://ai.example.test",
        plant=SimpleNamespace(url="https://ai.example.test/plant"))
    result = CrossUserResult(
        "LEAD", "the marker crossed accounts", "blkai123",
        [Evidence("observe", "https://ai.example.test/files", 200, "a" * 64,
                  "2027-01-02T15:45:26Z")],
        class_key="S2", class_title="Sensitive Data Exfiltration",
        direction="from_victim")
    _record_probe(plan, result)
    entries = OutcomeLedger().entries()
    assert entries[-1]["option"] == "aihunt"
    assert entries[-1]["shape"] == "live:ai.example.test:S2"
    assert entries[-1]["found"] is True
    assert entries[-1]["verdict"] == "LEAD"
