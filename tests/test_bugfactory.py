"""The bug factory creates real bugs in an ingested tree and scores the engine.

These tests pin the properties that make the number honest: a caught mutant is
caught by the predicted family, a class with no invariant is an admitted
survivor rather than a defect, a mutation that is not a bug on this pragma is
not scored, a dirty baseline blocks attribution, and a truncated clean is never
counted as a catch or a miss.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.bugfactory import CATALOGUE, run_bug_factory
from blackheart.bugfactory.catalogue import by_key
from blackheart.objectives import _OBJECTIVE_CATALOG

FIXTURES = Path(__file__).parent / "fixtures" / "bugfactory"


def _run(contract: str, **kwargs):
    return run_bug_factory(str(FIXTURES), contract=contract, depth=2, **kwargs)


def test_every_catalogue_entry_names_a_real_objective_category() -> None:
    assert CATALOGUE
    for mutation in CATALOGUE:
        assert mutation.category in _OBJECTIVE_CATALOG, mutation.key


def test_a_dropped_owner_guard_is_caught_by_the_authorization_family() -> None:
    report = _run("AuthVault", only=["drop-owner-guard"])
    (mutant,) = report.mutants
    assert mutant.status == "CAUGHT"
    assert mutant.violations and "authorization" in mutant.violations[0]
    assert report.verdict() == "ALL_CAUGHT"


def test_a_class_no_invariant_expresses_is_an_admitted_survivor() -> None:
    report = _run("AuthVault", only=["drop-nonzero-amount"])
    (mutant,) = report.mutants
    assert mutant.status == "MISSED"
    assert mutant.reason == "no invariant expresses this class"
    assert report.verdict() == "SURVIVORS"
    assert report.detection_rate == 0.0


def test_a_wrapping_only_mutation_is_not_a_bug_on_a_0_8_pragma() -> None:
    # The subtraction underflows and reverts on ^0.8, so removing the check
    # creates no bug and scoring it as a miss would accuse the engine wrongly.
    report = _run("AuthVault", only=["drop-balance-check"])
    (mutant,) = report.mutants
    assert mutant.status == "NOT_APPLICABLE"
    assert report.verdict() == "NO_MUTANTS"


def test_the_cap_mutant_is_reachable_because_the_alphabet_crosses_the_cap() -> None:
    # The declared domain tops out at 100 and the cap is 1000: without the
    # threshold values derived from the seeded cap, this mutant was unreachable.
    report = _run("CappedToken", only=["drop-supply-cap"])
    (mutant,) = report.mutants
    assert mutant.status == "CAUGHT"
    assert mutant.violations and "cap" in mutant.violations[0]


def test_the_whole_capped_tree_is_caught() -> None:
    report = _run("CappedToken")
    assert report.verdict() == "ALL_CAUGHT"
    assert report.detection_rate == 1.0
    assert report.complete


def test_a_dirty_baseline_blocks_attribution(tmp_path: Path) -> None:
    dirty = tmp_path / "Dirty.sol"
    dirty.write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Dirty {\n"
        "    address public owner;\n"
        "    function setOwner(address n) external { owner = n; }\n"
        "}\n", encoding="utf-8")
    report = run_bug_factory(str(tmp_path), contract="Dirty", depth=2)
    assert report.verdict() == "BLOCKED"
    assert "already violates" in report.reason
    assert report.mutants == []


def test_a_truncated_clean_is_never_counted_as_a_miss() -> None:
    report = run_bug_factory(str(FIXTURES), contract="CappedToken", depth=2,
                             max_sequences=1, only=["drop-supply-cap"])
    (mutant,) = report.mutants
    assert mutant.status in ("UNEVALUATED", "CAUGHT")
    if mutant.status == "UNEVALUATED":
        assert report.verdict() == "INCOMPLETE"
        assert not report.complete


def test_a_missing_source_is_refused() -> None:
    with pytest.raises(ValueError):
        run_bug_factory("/nonexistent/bugfactory", contract="X")


def test_the_report_renders_the_bound_and_the_survivors() -> None:
    text = _run("AuthVault").render()
    assert "bound: depth 2" in text
    assert "SURVIVORS" in text
    assert "drop-nonzero-amount" in text


def test_by_key_resolves_and_rejects() -> None:
    assert by_key("drop-owner-guard") is not None
    assert by_key("no-such-mutation") is None


def test_a_named_contract_the_tree_does_not_declare_is_refused() -> None:
    # Falling back to whichever file sorts first would mutate the wrong code
    # and report a number about a contract nobody asked about.
    report = run_bug_factory(str(FIXTURES), contract="NoSuchContract", depth=2)
    assert report.verdict() == "BLOCKED"
    assert "no Solidity source found" in report.reason


def test_a_nested_tree_is_mutated_at_the_mutated_file_s_path(tmp_path: Path) -> None:
    nested = tmp_path / "src" / "deep"
    nested.mkdir(parents=True)
    (nested / "AuthVault.sol").write_text(
        (FIXTURES / "AuthVault.sol").read_text(encoding="utf-8"), encoding="utf-8")
    report = run_bug_factory(str(tmp_path), contract="AuthVault", depth=2,
                             only=["drop-owner-guard"])
    (mutant,) = report.mutants
    assert mutant.status == "CAUGHT"
