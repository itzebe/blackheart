"""The bug-class ledger is the denominator, and it may not lie.

The value of ``blackheart.taxonomy`` is that an attack class cannot be silently
absent: it is MODELLED (an executable pair exists), LEAD (a rule flags it), or a
NAMED_GAP with the next action. These tests are the acceptance bar:

* every row is internally consistent and names a real model / rule / category;
* the ledger resolves against the live registry, the live rule packs and the
  live objective catalogue, so a removed model or rule shows up as a failure;
* the CLI and the doctor expose the ledger, and ``--check`` exits non-zero on a
  drift;
* the table covers every section of the master list.
"""

from __future__ import annotations

import json

import pytest

from blackheart import taxonomy
from blackheart.cli import build_parser


def test_the_ledger_is_consistent() -> None:
    taxonomy.validate()  # raises RuntimeError on any drift


def test_every_section_of_the_master_list_has_rows() -> None:
    for section in taxonomy.SECTIONS:
        assert taxonomy.by_section(section), f"section {section} is empty"


def test_every_class_has_exactly_one_status_and_a_title() -> None:
    for bug in taxonomy.all_classes():
        assert bug.status in taxonomy.STATUSES, bug.key
        assert bug.title, bug.key


def test_a_modelled_row_resolves_against_the_live_registry() -> None:
    from blackheart.invariants.registry import TARGET_SPECS

    names = {spec.name for spec in TARGET_SPECS} | set(taxonomy.DERIVED_MODELS)
    for bug in taxonomy.by_status(taxonomy.MODELLED):
        assert bug.model in names, f"{bug.key} names a model that does not exist"


def test_a_lead_row_resolves_against_the_live_rules() -> None:
    sources = taxonomy._lead_sources()
    for bug in taxonomy.by_status(taxonomy.LEAD):
        assert bug.lead in sources, f"{bug.key} names a rule that does not exist"


def test_a_named_gap_carries_a_reason_and_a_next_action() -> None:
    for bug in taxonomy.by_status(taxonomy.NAMED_GAP):
        assert bug.reason.strip(), bug.key
        assert bug.next_action.strip(), bug.key
        assert not bug.model and not bug.lead, bug.key


def test_the_gap_list_is_the_backlog() -> None:
    gaps = taxonomy.gaps()
    assert len(gaps) == taxonomy.counts()[taxonomy.NAMED_GAP]
    # Ordered by section then key, so the backlog reads in the master-list order.
    assert list(gaps) == sorted(gaps, key=lambda b: (b.section, b.key))


def test_counts_add_up() -> None:
    counts = taxonomy.counts()
    assert (counts[taxonomy.MODELLED] + counts[taxonomy.LEAD]
            + counts[taxonomy.NAMED_GAP]) == counts["total"]
    assert counts["total"] == len(taxonomy.all_classes())


def test_the_ledger_covers_the_whole_master_list() -> None:
    # A floor, not a target: the ledger is the list, so it must not shrink
    # silently when a row is deleted.
    assert taxonomy.counts()["total"] >= 130


def test_duplicate_keys_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    duplicate = taxonomy._m("evm.reentrancy.classic", "A", "dup",
                            "callback-reentrancy", "callback-reentrancy")
    monkeypatch.setattr(taxonomy, "_TABLE", taxonomy._TABLE + (duplicate,))
    with pytest.raises(RuntimeError, match="duplicate key"):
        taxonomy.validate()


def test_a_modelled_row_naming_a_missing_model_is_refused(
        monkeypatch: pytest.MonkeyPatch) -> None:
    bad = taxonomy._m("x.bad", "A", "bad", "no-such-target", "callback-reentrancy")
    monkeypatch.setattr(taxonomy, "_TABLE", taxonomy._TABLE + (bad,))
    with pytest.raises(RuntimeError, match="does not exist"):
        taxonomy.validate()


def test_a_gap_without_a_next_action_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    bad = taxonomy.BugClass("x.gap", "A", "gap", taxonomy.NAMED_GAP, reason="why")
    monkeypatch.setattr(taxonomy, "_TABLE", taxonomy._TABLE + (bad,))
    with pytest.raises(RuntimeError, match="next action"):
        taxonomy.validate()


def test_cli_check_passes_and_reports_the_counts(capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    args = parser.parse_args(["taxonomy", "--check"])
    assert args.func(args) == 0
    out = capsys.readouterr().out
    assert "OK" in out and "named gaps" in out


def test_cli_gaps_lists_the_backlog(capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    args = parser.parse_args(["taxonomy", "--gaps"])
    assert args.func(args) == 0
    out = capsys.readouterr().out
    for bug in taxonomy.gaps():
        assert bug.key in out


def test_cli_json_filters_by_section(capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    args = parser.parse_args(["taxonomy", "--json", "--section", "G"])
    assert args.func(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["classes"]
    assert all(row["section"] == "G" for row in payload["classes"])


def test_cli_markdown_names_the_gap_actions(capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    args = parser.parse_args(["taxonomy", "--status", "NAMED_GAP"])
    assert args.func(args) == 0
    out = capsys.readouterr().out
    first = taxonomy.gaps()[0]
    assert first.next_action.split()[0] in out
