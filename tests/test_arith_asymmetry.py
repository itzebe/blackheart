"""Acceptance bar for the arithmetic-guard asymmetry check.

The class is a subtraction that one path orders and its twin does not. It was
found in a live Move target only after a human read the pair, which is the whole
argument for a mechanical sibling check: the guard is not in the routine that
lacks it, so no routine-local rule can see it.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from blackheart.ingest import arith_asymmetry as arith
from blackheart.ways import clone_drift

FIXTURES = Path(__file__).parent / "fixtures" / "arith_asymmetry"


def _leads_for(name: str) -> list[arith.ArithAsymmetry]:
    path = FIXTURES / name
    units = clone_drift.extract_units(str(path), path.read_text())
    leads, _ = arith.find_asymmetries(units)
    return leads


def test_the_move_repay_against_its_liquidation_twin_is_a_lead() -> None:
    """The defect a human found by hand, now found mechanically."""
    leads = _leads_for("vulnerable.move")

    assert len(leads) == 1
    lead = leads[0]
    assert lead.name == "handle_repay"
    assert lead.twin_name == "handle_liquidation"
    assert lead.operand == "debt_amount - debt_interest"
    assert lead.operator == "-"
    assert lead.severity == "high"
    # the twin's guard is quoted, so a reader can check it without opening the file
    assert "debt_amount > debt_interest" in lead.twin_guard
    assert lead.line > 0 and lead.twin_line > 0


def test_the_guarded_twin_is_clean() -> None:
    """Both paths establish the ordering: no lead, so the check discriminates."""
    assert _leads_for("guarded.move") == []


@pytest.mark.parametrize(
    ("fixture", "function", "operand", "guard_fragment"),
    [
        ("vulnerable.rs", "handle_repay", "debt_amount - interest", "saturating_sub"),
        ("vulnerable.py", "handle_repay", "debt_amount - interest", "max"),
        ("Vulnerable.sol", "handleRepay", "debtAmount - interest", "debtAmount > interest"),
    ],
)
def test_the_class_is_not_move_specific(
    fixture: str, function: str, operand: str, guard_fragment: str
) -> None:
    """One reader, four languages: Rust, Python, Solidity and Move agree."""
    leads = _leads_for(fixture)

    assert len(leads) == 1, f"{fixture}: expected exactly one lead, got {len(leads)}"
    assert leads[0].name == function
    assert leads[0].operand == operand
    assert guard_fragment in leads[0].twin_guard


def test_the_lead_is_json_serialisable() -> None:
    """`--json` must be able to render it, so no live objects leak into the dict."""
    payload = json.dumps(_leads_for("vulnerable.move")[0].to_dict())

    assert '"kind": "arith-guard-asymmetry"' in payload


def test_a_loop_counter_subtraction_is_not_a_site() -> None:
    """`i - 1` is a counter, not a quantity whose ordering carries meaning."""
    source = """
    fn walk_a(limit: u64) -> u64 {
        let mut i = 0;
        while i < limit { i = i - 1; }
        i
    }
    fn walk_b(limit: u64) -> u64 {
        let mut i = 0;
        while i < limit { i = i - 1; }
        i
    }
    """
    units = clone_drift.extract_units("walk.move", source)

    leads, _ = arith.find_asymmetries(units)

    assert leads == []


def test_a_guarded_division_reads_its_zero_check() -> None:
    """The same asymmetry on `/`: one path checks the divisor, the other does not."""
    source = """
    fn rate_a(total: u64, supply: u64) -> u64 {
        let per_share = total / supply;
        per_share
    }
    fn rate_b(total: u64, supply: u64) -> u64 {
        let per_share = if (supply != 0) { total / supply } else { 0 };
        per_share
    }
    """
    units = clone_drift.extract_units("rate.move", source)

    leads, _ = arith.find_asymmetries(units)

    assert len(leads) == 1
    assert leads[0].operator == "/"
    assert leads[0].name == "rate_a"
    assert "supply != 0" in leads[0].twin_guard


@pytest.mark.parametrize(
    "header",
    [
        "fun plain(",
        "public fun visible(",
        "public(package) fun packaged(",
        "public(friend) fun friended(",
        "public entry fun entrying(",
        "entry fun bare_entry(",
    ],
)
def test_every_move_visibility_form_is_extracted(header: str) -> None:
    """A Move module read none of these, which hid a whole language from the check."""
    source = f"module probe::m;\n{header}x: u64): u64 {{ x }}\n"

    units = clone_drift.extract_units("m.move", source)

    assert len(units) == 1, f"{header!r} was not extracted"


def test_scan_tree_reports_its_own_denominator(tmp_path: Path) -> None:
    """A scan says how many files and routines it read, so a clean run is not empty."""
    target = tmp_path / "protocol"
    target.mkdir()
    for name in ("vulnerable.move", "vulnerable.rs"):
        shutil.copy(FIXTURES / name, target / name)

    leads, stats = arith.scan_tree(target)

    assert stats.files_read == 2
    assert stats.units >= 4
    assert stats.truncated is False
    assert len(leads) == 2
    assert {lead.path for lead in leads} == {"vulnerable.move", "vulnerable.rs"}


def test_one_row_per_defect_however_many_twins_guard_it() -> None:
    """A bare site pairs with every clone; the report keeps the closest twin once."""
    leads, _ = arith.scan_tree(FIXTURES)

    # four vulnerable files, each defect reported once — not once per twin
    assert len(leads) == 4
    assert len({(lead.path, lead.line, lead.operand) for lead in leads}) == len(leads)
    move = next(lead for lead in leads if lead.path.endswith(".move"))
    # a same-file twin wins the tie: that is the pair the author wrote side by side
    assert move.twin_path == move.path
    assert move.twin_name == "handle_liquidation"


def test_a_quantity_named_at_another_length_still_pairs() -> None:
    """One routine spells the quantity `debt_amount`, the twin `total_debt_amount`.

    The defect is the same defect; a name difference between the two paths is not
    a defence, so the sites must still pair.
    """
    source = """
module probe::renamed;
public fun handle_repay(debt_amount: u64, debt_interest: u64): u64 {
    let burned = debt_amount - debt_interest;
    burned
}
public fun handle_settle(total_debt_amount: u64, debt_interest: u64): u64 {
    let burned = if (total_debt_amount > debt_interest) { total_debt_amount - debt_interest } else { 0 };
    burned
}
"""
    units = clone_drift.extract_units("renamed.move", source)

    leads, _ = arith.find_asymmetries(units)

    assert len(leads) == 1
    assert leads[0].name == "handle_repay"
    assert leads[0].twin_name == "handle_settle"
    assert leads[0].basis == "similar"
    assert leads[0].operand == "debt_amount - debt_interest"


def test_a_twin_whose_body_diverged_is_still_a_sibling() -> None:
    """`handle_repay` grew and `handle_liquidation` did not.

    A similarity threshold over the bodies hides exactly the pair the author
    wrote side by side, so a shared operation family and the same quantity are
    evidence enough on their own.
    """
    filler = "\n".join(f"    let step{index} = debt_amount + {index};" for index in range(12))
    source = f"""
module probe::diverged;
public fun handle_repay(debt_amount: u64, debt_interest: u64): u64 {{
{filler}
    debt_amount - debt_interest
}}
public fun handle_liquidation(debt_amount: u64, debt_interest: u64): u64 {{
    if (debt_amount > debt_interest) {{ debt_amount - debt_interest }} else {{ 0 }}
}}
"""
    units = clone_drift.extract_units("diverged.move", source)

    leads, _ = arith.find_asymmetries(units)

    assert len(leads) == 1
    assert leads[0].name == "handle_repay"
    assert leads[0].twin_name == "handle_liquidation"
    assert leads[0].basis == "family"


def test_a_sibling_working_on_another_quantity_is_not_a_lead() -> None:
    """Sibling names are not enough: the arithmetic must be on the same quantity.

    `reserve_amount` and `debt_amount` share a word but are different quantities,
    and claiming otherwise would be the guess this tool refuses to make.
    """
    source = """
module probe::unrelated;
public fun handle_repay(reserve_amount: u64, fee: u64): u64 {
    reserve_amount - fee
}
public fun handle_liquidation(debt_amount: u64, debt_interest: u64): u64 {
    if (debt_amount > debt_interest) { debt_amount - debt_interest } else { 0 }
}
"""
    units = clone_drift.extract_units("unrelated.move", source)

    leads, _ = arith.find_asymmetries(units)

    assert leads == []


def test_a_guard_written_as_a_helper_call_is_not_an_accusation() -> None:
    """`if (!is_solvent(...))` establishes the ordering as a comparison does.

    This reader cannot evaluate the call, so the site is UNKNOWN rather than
    bare: an unreadable guard is not an absent one, and calling it absent would
    accuse a routine that is in fact guarded.
    """
    source = """
module probe::helper;
public fun handle_repay(debt_amount: u64, debt_interest: u64): u64 {
    if (!is_solvent(debt_amount, debt_interest)) { abort 0 };
    debt_amount - debt_interest
}
public fun handle_liquidation(debt_amount: u64, debt_interest: u64): u64 {
    if (debt_amount > debt_interest) { debt_amount - debt_interest } else { 0 }
}
fun is_solvent(a: u64, b: u64): bool { a > b }
"""
    units = clone_drift.extract_units("helper.move", source)

    leads, _ = arith.find_asymmetries(units)

    assert leads == []
    # compared, not judged: the count travels so the gap is visible
    assert arith.unread_guards(units) == 1


def test_a_conditional_that_does_not_establish_the_ordering_is_still_bare() -> None:
    """`assert!(debt_amount > 0)` says nothing about `debt_amount >= debt_interest`.

    Reading any conditional as a guard would suppress the defect this check
    exists to find, so a comparison against a literal is not the ordering.
    """
    source = """
module probe::literal;
public fun handle_repay(debt_amount: u64, debt_interest: u64): u64 {
    assert!(debt_amount > 0);
    debt_amount - debt_interest
}
public fun handle_liquidation(debt_amount: u64, debt_interest: u64): u64 {
    if (debt_amount > debt_interest) { debt_amount - debt_interest } else { 0 }
}
"""
    units = clone_drift.extract_units("literal.move", source)

    leads, _ = arith.find_asymmetries(units)

    assert len(leads) == 1
    assert leads[0].name == "handle_repay"
    assert arith.unread_guards(units) == 0
