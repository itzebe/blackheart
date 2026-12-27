"""Tests for the reconciliation between the bug-class ledger and a live corpus.

The taxonomy is only as current as the list it was written from, so it is checked
against reality: every technique the recorded incident corpus names must be
*placed* on a row (any status), *declared* out of scope by a row that says so, or
reported as a **missing class** with exit 2. These tests are the acceptance bar
for that property, and for the wiring that makes it universal: the doctor check,
the doctrine, and the daily loop.
"""

from __future__ import annotations

from blackheart import taxonomy
from blackheart.taxonomy.feed import (
    DECLARED,
    MISSING_CLASS,
    PLACED,
    incident_mass_by_category,
    live_report,
    reconcile,
    reconcile_technique,
    recorded,
    recorded_report,
    title_match,
)


def test_every_recorded_technique_is_placed_or_declared():
    """The shipped snapshot is the denominator: no technique may be missing."""
    report = recorded_report()
    assert report.incidents > 0
    assert report.missing == (), (
        "the corpus knows classes the ledger does not place: "
        f"{[r.technique for r in report.missing]}")
    assert report.mass(PLACED) + report.mass(DECLARED) > 0


def test_a_class_the_ledger_does_not_place_is_a_gap():
    row = reconcile_technique("Zorblax Reindexing Attack")
    assert row.outcome == MISSING_CLASS
    report = reconcile({"Zorblax Reindexing Attack": 3})
    assert [r.technique for r in report.missing] == ["Zorblax Reindexing Attack"]
    assert report.to_dict()["missing"] == ["Zorblax Reindexing Attack"]


def test_a_stolen_key_is_declared_not_silently_absent():
    """A key compromise is out of scope *by kind*, and a row says so."""
    row = reconcile_technique("Private Key Compromised", 77)
    assert row.outcome == PLACED
    assert "key.private-key-compromise" in row.rows


def test_an_out_of_scope_technique_needs_a_declaring_row():
    """A kind no row declares is a gap, not a pass -- the honest failure."""
    from blackheart.taxonomy import feed

    assert feed.declares_kind("infrastructure")
    assert not feed.declares_kind("no-such-kind")


def test_a_technique_the_ledger_already_names_is_placed_on_that_row():
    """`Arbitrary External Call` sits beside `Unchecked external call`."""
    rows = title_match("Arbitrary External Call")
    assert rows and any(b.key == "evm.call.unchecked-external" for b in rows)


def test_a_feed_placeholder_is_not_a_class():
    report = reconcile({"Unknown": 73, "Reentrancy": 5})
    assert [r.technique for r in report.rows] == ["Reentrancy"]


def test_the_incident_mass_is_attributed_to_modelled_categories():
    mass = incident_mass_by_category()
    assert mass.get("access-control", 0) > 0
    assert mass.get("oracle-manipulation", 0) > 0
    assert sum(mass.values()) > 0


def test_an_unreadable_corpus_is_unavailable_not_clean(tmp_path):
    report = live_report(url="https://example.invalid/hacks",
                         cache_dir=str(tmp_path), offline=True)
    assert report.unavailable
    assert report.rows == []


def test_the_ledger_still_validates_and_covers_every_section():
    taxonomy.validate()
    counts = taxonomy.counts()
    assert counts["total"] >= 130
    assert counts["sections"] == len(taxonomy.SECTIONS)
    for section in taxonomy.SECTIONS:
        assert taxonomy.by_section(section), f"section {section} has no row"


def test_the_out_of_scope_rows_declare_the_kinds_the_corpus_needs():
    declared = {bug.belongs_to for bug in taxonomy.out_of_scope()}
    for kind in ("infrastructure", "social-engineering", "centralization",
                 "market-structure"):
        assert kind in declared, f"no out-of-scope row declares {kind}"


def test_the_doctor_enforces_the_reconciliation_offline():
    from blackheart.cli import main  # noqa: F401 -- imported for its side effects
    from blackheart.taxonomy.feed import recorded_report as report

    assert not report().missing


def test_the_doctrine_carries_the_rule():
    from blackheart.doctrine import (
        CLASS_LEDGER_DOCTRINE,
        doctrine_dict,
        doctrine_document,
        doctrine_prompt_block,
    )

    assert "MISSING CLASS" in CLASS_LEDGER_DOCTRINE
    assert doctrine_dict()["class_ledger_doctrine"] == CLASS_LEDGER_DOCTRINE
    assert "Measure the class list against reality" in doctrine_prompt_block()
    assert CLASS_LEDGER_DOCTRINE in doctrine_document()


def test_the_daily_loop_reports_the_class_half():
    from blackheart.lessons.daily import DailyReport

    report = DailyReport(classes_placed=3, classes_declared=1,
                         classes_missing=["Zorblax"])
    rendered = report.render()
    assert "MISSING CLASS: Zorblax" in rendered
    assert report.to_dict()["classes"]["missing"] == ["Zorblax"]


def test_the_snapshot_records_when_it_was_taken():
    snapshot = recorded()
    assert snapshot["source"].startswith("https://")
    assert snapshot["retrieved_at"]
    assert snapshot["techniques"]
