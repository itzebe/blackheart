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

from blackheart.bugfactory import CATALOGUE, discover_contracts, run_bug_factory
from blackheart.bugfactory.catalogue import by_key
from blackheart.ingest.source_model import derive_model_target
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


def test_an_unconsumed_allowance_is_caught() -> None:
    """Approval abuse: a transferFrom that never spends the allowance.

    Every balance stays consistent, so no conservation or solvency invariant
    sees it -- the engine derives ``allowance-consumption`` from the model's own
    shape and the step records it.
    """
    token = FIXTURES / "token"
    report = run_bug_factory(str(token), contract="AllowanceToken", depth=3,
                             max_sequences=150_000, only=["drop-allowance-debit"])
    result = report.mutants[0]
    assert result.status == "CAUGHT", result.reason
    assert result.violations and "allowance-consumption" in result.violations[0]
    # The twin that does consume it derives no such invariant.
    safe = derive_model_target(str(token), contract="AllowanceToken").target
    assert not [i for i in safe.invariants() if "allowance-consumption" in i.inv_id]


def test_a_correct_allowance_is_not_flagged_in_any_spelling() -> None:
    """The three ways real tokens consume an allowance, none of them a bug.

    A compound debit (the OZ 4 idiom), a plain assignment (DVDF), and a write
    inside an internal helper (OZ 5's ``_spendAllowance``). Reading only the
    operation's own compound debits flagged the last two -- a false positive on
    a correct token is worse than a miss, so all three are pinned.
    """
    for tree, contract in ((FIXTURES / "token", "AllowanceToken"),
                           (FIXTURES / "token_assign", "AssignToken"),
                           (FIXTURES / "token_oz5", "OZ5Token")):
        target = derive_model_target(str(tree), contract=contract).target
        assert not [i for i in target.invariants()
                    if "allowance-consumption" in i.inv_id], contract


def test_the_assignment_spelling_of_the_allowance_is_caught() -> None:
    report = run_bug_factory(str(FIXTURES / "token_assign"), contract="AssignToken",
                             depth=3, max_sequences=150_000,
                             only=["drop-allowance-assignment"])
    (mutant,) = report.mutants
    assert mutant.status == "CAUGHT", mutant.reason
    assert "allowance-consumption" in mutant.violations[0]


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


def test_the_reentrancy_reorder_is_caught_on_wrapping_arithmetic() -> None:
    # On ^0.7 the second debit wraps instead of reverting, so the reorder is a
    # real drain; the engine catches it at depth 3 on the ether ledger.
    legacy = FIXTURES / "legacy"
    report = run_bug_factory(str(legacy), contract="LegacyBank", depth=3,
                             only=["reorder-debit-after-call"])
    (mutant,) = report.mutants
    assert mutant.status == "CAUGHT"
    assert mutant.violations and "solvency" in mutant.violations[0]


def test_the_reentrancy_reorder_is_not_scored_on_checked_arithmetic() -> None:
    # On ^0.8 the double debit underflows and reverts, so the reorder is not
    # exploitable with a per-actor ledger. Scoring it as a miss would accuse a
    # correct model; the entry is deliberately pragma-aware.
    bank = FIXTURES / "callbank"
    report = run_bug_factory(str(bank), contract="CallBank", depth=2,
                             only=["reorder-debit-after-call"])
    (mutant,) = report.mutants
    assert mutant.status == "NOT_APPLICABLE"
    assert report.verdict() == "NO_MUTANTS"


def test_a_duplicated_supply_credit_is_caught_by_conservation() -> None:
    token = FIXTURES / "token"
    report = run_bug_factory(str(token), contract="AllowanceToken", depth=2,
                             only=["duplicate-supply-credit"])
    (mutant,) = report.mutants
    assert mutant.status == "CAUGHT"
    assert mutant.violations and "conservation" in mutant.violations[0]


def test_the_injected_backdoors_are_caught() -> None:
    mint = run_bug_factory(str(FIXTURES), contract="CappedToken", depth=2,
                           only=["inject-unauthorized-mint"])
    owner = run_bug_factory(str(FIXTURES), contract="AuthVault", depth=2,
                            only=["inject-owner-overwrite"])
    assert mint.mutants[0].status == "CAUGHT"
    assert owner.mutants[0].status == "CAUGHT"
    assert "authorization" in owner.mutants[0].violations[0]


def test_every_tree_scores_its_applicable_mutants(tmp_path: Path) -> None:
    for tree, contract, depth in ((FIXTURES, "CappedToken", 2),
                                  (FIXTURES / "token", "AllowanceToken", 2),
                                  (FIXTURES / "legacy", "LegacyBank", 3)):
        report = run_bug_factory(str(tree), contract=contract, depth=depth,
                                 emit_dir=str(tmp_path / contract))
        assert report.verdict() == "ALL_CAUGHT", (contract, report.render())
        assert report.evaluated >= 3
        assert report.emitted


def test_emit_writes_a_labelled_vulnerable_contract(tmp_path: Path) -> None:
    report = run_bug_factory(str(FIXTURES), contract="CappedToken", depth=2,
                             only=["drop-supply-cap"],
                             emit_dir=str(tmp_path / "bugs"))
    (mutant,) = report.mutants
    assert mutant.emitted
    written = Path(mutant.emitted).read_text(encoding="utf-8")
    assert "GENERATED by blackheart bugfactory" in written
    assert "deliberately vulnerable" in written
    assert "require(totalSupply + amount <= cap)" not in written
    assert report.to_dict()["emitted"] == [mutant.emitted]


def test_an_unknown_catalogue_entry_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown catalogue"):
        run_bug_factory(str(FIXTURES), contract="AuthVault", only=["no-such-entry"])


def test_the_sweep_scores_every_concrete_contract() -> None:
    from blackheart.bugfactory import discover_contracts, run_sweep

    names = discover_contracts(str(FIXTURES))
    assert {"AuthVault", "CappedToken", "CallBank", "LegacyBank"} <= set(names)
    sweep = run_sweep(str(FIXTURES), depth=2, time_budget=300)
    assert sweep.evaluated >= 15
    assert sweep.caught >= 15
    assert sweep.verdict() in ("SURVIVORS", "ALL_CAUGHT")
    assert any(c["contract"] == "CappedToken" for c in sweep.to_dict()["contracts"])


def test_an_interface_library_and_abstract_contract_are_not_swept() -> None:
    from blackheart.bugfactory import discover_contracts

    names = discover_contracts(str(FIXTURES / "shapes"))
    assert names == ["Concrete"]


def test_a_statement_reorder_is_a_model_change_not_an_unmodelled_gap() -> None:
    # At depth 2 the reordered legacy bank is a search miss; reading it as
    # "not modelled" would send the operator to the wrong module.
    report = run_bug_factory(str(FIXTURES / "legacy"), contract="LegacyBank",
                             depth=2, only=["reorder-debit-after-call"])
    (mutant,) = report.mutants
    assert mutant.status == "MISSED"
    assert mutant.model_changed


def test_the_sweep_honours_its_time_budget() -> None:
    # A budget too small for the whole tree stops after the contracts it could
    # afford and names the rest; it never reports the skipped ones as clean.
    from blackheart.bugfactory import run_sweep

    sweep = run_sweep(str(FIXTURES), depth=2, time_budget=0.001)
    assert sweep.skipped
    assert len(sweep.results) + len(sweep.skipped) == len(discover_contracts(str(FIXTURES)))
    assert sweep.verdict() != "ALL_CAUGHT" or not sweep.skipped


def test_an_injection_lands_in_the_named_contract_not_the_last_brace() -> None:
    # A file that declares an interface after the contract must not receive the
    # backdoor: that would be a mutation of code nobody asked about.
    from blackheart.bugfactory.catalogue import inject_unauthorized_mint

    text = (
        "pragma solidity ^0.8.20;\n"
        "contract A {\n"
        "    mapping(address => uint256) public balanceOf;\n"
        "    uint256 public totalSupply;\n"
        "    function mint(uint256 a) external { totalSupply += a; balanceOf[msg.sender] += a; }\n"
        "}\n"
        "interface B { function f() external; }\n")
    mutated, count = inject_unauthorized_mint(text, contract="A")
    assert count == 1
    assert mutated.index("__bfMint") < mutated.index("interface B")


def test_the_injected_names_are_the_source_s_own_slots() -> None:
    # A hardcoded balanceOf/totalSupply writes a phantom slot on a contract that
    # spells its state _balances/_totalSupply.
    from blackheart.bugfactory.catalogue import inject_unauthorized_mint

    text = ("pragma solidity ^0.8.20;\ncontract OZ4 {\n"
            "    mapping(address => uint256) private _balances;\n"
            "    uint256 private _totalSupply;\n"
            "    function mint(uint256 a) external { _totalSupply += a; _balances[msg.sender] += a; }\n"
            "}\n")
    mutated, count = inject_unauthorized_mint(text, contract="OZ4")
    assert count == 1
    assert "_balances[msg.sender] += _totalSupply;" in mutated
