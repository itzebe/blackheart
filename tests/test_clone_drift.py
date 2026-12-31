"""Clone-drift discovery: the copy that lacks the check its twin carries."""

from pathlib import Path

from blackheart.ways.clone_drift import extract_units, scan_tree

FIXTURES = Path(__file__).parent / "fixtures" / "clone_drift"


def test_a_missing_bound_check_in_a_python_copy_is_reported():
    leads, _ = scan_tree(FIXTURES / "vulnerable")
    assert len(leads) == 1
    lead = leads[0]
    assert (lead.path, lead.name) == ("beta.py", "withdraw")
    assert "<=" in lead.missing_check
    assert "assert" in lead.missing_check
    assert "< =" in lead.missing_check_shape
    assert lead.twin_path == "alpha.py"
    assert lead.severity == "medium"


def test_the_guarded_pair_reports_nothing():
    leads, stats = scan_tree(FIXTURES / "guarded")
    assert leads == []
    assert stats.units >= 2  # the pair really was read and compared


def test_a_commented_out_check_is_not_a_check():
    leads, _ = scan_tree(FIXTURES / "commented")
    assert [lead.path for lead in leads] == ["beta.py"]


def test_solidity_copies_are_compared_too():
    leads, _ = scan_tree(FIXTURES / "solidity")
    assert [lead.path for lead in leads] == ["Beta.sol"]
    assert "require" in leads[0].missing_check


def test_a_java_method_pair_is_compared():
    leads, _ = scan_tree(FIXTURES / "java")
    assert [lead.path for lead in leads] == ["Beta.java"]
    assert "if" in leads[0].missing_check


def test_dissimilar_functions_are_not_clones():
    leads, stats = scan_tree(FIXTURES / "unrelated")
    assert leads == []
    assert stats.units == 2


def test_an_authority_check_is_high_severity(tmp_path):
    guarded = """contract A {
    function setFee(uint256 fee) external {
        checkOwner(msg.sender);
        total = fee;
        lastFee = fee;
        emit Fee(fee);
    }
}
"""
    unguarded = """contract B {
    function setFee(uint256 fee) external {
        total = fee;
        lastFee = fee;
        emit Fee(fee);
    }
}
"""
    (tmp_path / "A.sol").write_text(guarded, encoding="utf-8")
    (tmp_path / "B.sol").write_text(unguarded, encoding="utf-8")
    leads, _ = scan_tree(tmp_path)
    assert len(leads) == 1
    assert leads[0].path == "B.sol"
    assert leads[0].severity == "high"
    assert "checkOwner" in leads[0].missing_check


def test_a_brace_inside_a_string_does_not_end_the_body():
    source = (
        "contract A {\n"
        "    function f(uint256 x) external {\n"
        '        require(x > 0, "}");\n'
        "        total = x;\n"
        "        last = x;\n"
        "        emit F(x);\n"
        "    }\n"
        "}\n"
    )
    units = extract_units("A.sol", source)
    assert [unit.name for unit in units] == ["f"]
    assert units[0].checks  # the require was read, not swallowed by the brace


def test_a_replaced_guard_is_reported_in_both_directions():
    leads, _ = scan_tree(FIXTURES / "replaced")
    by_file = {lead.path: lead.missing_check for lead in leads}
    assert set(by_file) == {"alpha.py", "beta.py"}
    # each copy is reported for the check the *other* carries
    assert "balance" in by_file["alpha.py"]
    assert "owner" in by_file["beta.py"]


def test_the_quoted_check_is_the_line_the_file_contains():
    leads, _ = scan_tree(FIXTURES / "solidity")
    quoted = leads[0].missing_check
    body = (FIXTURES / "solidity" / "Alpha.sol").read_text(encoding="utf-8")
    assert quoted in body
    assert '"insufficient"' in quoted


def test_a_dash_comment_is_not_a_check():
    leads, _ = scan_tree(FIXTURES / "dash_comment")
    assert [lead.path for lead in leads] == ["beta.lua"]


def test_a_skipped_unit_is_counted_rather_than_dropped():
    _, stats = scan_tree(FIXTURES / "short")
    assert stats.skipped_units.get("fewer than a dozen tokens") == 2


def test_truncation_is_reported_rather_than_hidden():
    _, stats = scan_tree(FIXTURES / "vulnerable", max_units=1)
    assert stats.truncated is True


def test_a_dropped_guard_on_a_small_function_is_still_reported():
    """The pair a dropped check creates must not disappear with the check.

    Sizing the unit by its body alone made the guard-free copy fall under the
    token floor, so the pair was never compared -- the one case this technique
    exists for. The signature counts toward the size now, and a same-name pair is
    admitted when the bodies agree once their check lines are set aside.
    """
    leads, stats = scan_tree(FIXTURES / "dropped_guard")
    assert stats.units == 2  # both copies were read, including the unguarded one
    assert [lead.path for lead in leads] == ["beta.py"]
    assert "require" in leads[0].missing_check


def test_a_same_name_pair_with_different_bodies_is_not_a_clone():
    """Setting the checks aside must not make unrelated routines look alike."""
    leads, stats = scan_tree(FIXTURES / "same_name_unrelated")
    assert stats.units == 2
    assert leads == []


def test_a_guard_with_a_different_operator_is_a_lead():
    """A guard that *changed* is a lead in both directions, not a shared check."""
    leads, _ = scan_tree(FIXTURES / "operator_diff")
    assert {lead.path for lead in leads} == {"alpha.py", "beta.py"}
    assert any(">" in lead.missing_check for lead in leads)
    assert any(">=" in lead.missing_check for lead in leads)
