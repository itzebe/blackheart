"""Tests for the universal completeness gate.

The gate must be *non-vacuous*: a clean core admits a negative, and every single
way a target can be incompletely seen downgrades that negative. These tests pin
each dimension, the downgrade rule, the blind-spot join, and the two top-level
results that expose the report.
"""

from __future__ import annotations

import json

from blackheart.completeness import (
    CLOSED,
    DIMENSION_ORDER,
    EXERCISED,
    MODELLED,
    NOT_ATTEMPTED,
    OPEN,
    UNMODELLED,
    LeadLedger,
    applicable_categories,
    assess,
    branch_dimension,
    class_confidence,
    class_dimension,
    exercise_dimension,
    intake_dimension,
    language_dimension,
    leads_dimension,
    composition_dimension,
    guard_dimension,
    search_dimension,
    state_dimension,
    symbolic_dimension,
)
from blackheart.hunt.orchestrator import HuntResult
from blackheart.pipeline import PipelineResult


def _full_language(**over) -> dict:
    payload = {
        "status": "FULL",
        "detected": {"solidity": 3},
        "unscanned": (),
        "scanned_language": "solidity",
    }
    payload.update(over)
    return payload


def test_complete_core_admits_a_negative():
    report = assess("t", language=_full_language(),
                    model={"available": True, "gaps": []})
    assert report.verdict == "COMPLETE"
    assert report.admissible("NO_VIOLATION")
    assert report.downgrade("NO_VIOLATION") == "NO_VIOLATION"


def test_unscanned_language_is_open_and_downgrades():
    report = assess("t", language=_full_language(status="PARTIAL", unscanned=("rust",)),
                    model={"available": True, "gaps": []})
    assert report.verdict == "INCOMPLETE"
    assert "language" in [d.key for d in report.open_dimensions]
    assert report.downgrade("NO_VIOLATION") == "INCOMPLETE"


def test_model_gap_is_open_and_downgrades():
    report = assess(
        "t", language=_full_language(),
        model={"available": True,
               "gaps": [{"kind": "statement", "path": "A.sol", "line": 3,
                         "statement": "assembly"}]},
    )
    assert report.verdict == "INCOMPLETE"
    assert "model" in [d.key for d in report.open_dimensions]
    assert "assembly" in report.reason


def test_unattempted_model_makes_a_negative_inadmissible():
    report = assess("t", language=_full_language())
    assert report.verdict == "PARTIAL"
    assert not report.admissible("NO_VIOLATION")
    assert report.downgrade("NO_VIOLATION") == "INCOMPLETE"
    assert "model" in [d.key for d in report.not_attempted]


def test_single_opened_file_is_closed_language():
    dim = language_dimension({"status": "UNKNOWN", "scanned_language": "solidity",
                              "detected": {}, "unscanned": ()})
    assert dim.status == CLOSED


def test_suppressed_lead_is_open_but_visible_leads_are_not():
    assert leads_dimension({"leads": [], "suppressed": ["reentrancy"]}).status == OPEN
    assert leads_dimension({"leads": [1, 2], "suppressed": []}).status == CLOSED


def test_search_bounded_is_open_exhaustive_is_closed():
    assert search_dimension({"exhaustive": False, "complete_to_depth": 4}).status == OPEN
    assert search_dimension({"exhaustive": True, "complete_to_depth": 4}).status == CLOSED


def test_symbolic_unsupported_is_open():
    assert symbolic_dimension({"unsupported": ["JUMP"]}).status == OPEN
    assert symbolic_dimension({"unsupported": []}).status == CLOSED


def test_intake_only_complete_closes():
    assert intake_dimension({"status": "COMPLETE"}).status == CLOSED
    assert intake_dimension({"status": "PARTIAL"}).status == OPEN


def test_nothing_attempted_is_unassessed():
    report = assess("t")
    assert report.verdict == "UNASSESSED"
    assert len(report.not_attempted) == len(DIMENSION_ORDER)


def test_downgrade_never_touches_a_finding_status():
    report = assess("t")  # unassessed
    assert report.downgrade("VERIFIED") == "VERIFIED"


def test_blind_spots_name_every_unclosed_dimension():
    report = assess("t", language=_full_language(),
                    model={"available": True, "gaps": []})
    gates = report.blind_spots().gates
    for gate in ("scanner", "search", "symbolic", "execution"):
        assert gate in gates


def test_pipeline_result_exposes_a_complete_report():
    result = PipelineResult(
        address="0xabc", chain_id=1,
        coverage=_full_language(),
        model_coverage={"available": True, "gaps": []},
        certificate={"exhaustive": True, "complete_to_depth": 4},
    )
    assert result.completeness["verdict"] == "COMPLETE"
    assert result.to_dict()["completeness"]["verdict"] == "COMPLETE"


def test_pipeline_result_downgrades_on_a_model_gap():
    result = PipelineResult(
        address="0xabc", chain_id=1,
        coverage=_full_language(),
        model_coverage={"available": True,
                        "gaps": [{"kind": "statement", "path": "A.sol", "line": 1}]},
        certificate={"exhaustive": True},
    )
    assert result.completeness["verdict"] == "INCOMPLETE"
    assert "model" in result.completeness["open"]


def test_hunt_result_exposes_the_report():
    result = HuntResult(target="t", model_coverage={"available": True, "gaps": []},
                        certificate={"exhaustive": True, "complete_to_depth": 4})
    # a hunt's core is the model dimension, so a closed model + exhaustive
    # search is complete even without language coverage
    assert result.completeness["verdict"] == "COMPLETE"
    assert "completeness" in result.to_dict()


def test_cli_clean_contract_is_complete(tmp_path):
    path = tmp_path / "Clean.sol"
    path.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Clean {\n"
        "    mapping(address => uint256) public bal;\n"
        "    uint256 public total;\n"
        "    function deposit(uint256 a) external { bal[msg.sender] += a; total += a; }\n"
        "}\n"
    )
    from blackheart.cli import main

    assert main(["completeness", str(path), "--json"]) == 0


def test_cli_unmodelled_contract_exits_two(tmp_path, capsys):
    path = tmp_path / "Gappy.sol"
    path.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Gappy {\n"
        "    uint256 public x;\n"
        "    function f() external { assembly { mstore(0, 1) } }\n"
        "}\n"
    )
    from blackheart.cli import main

    code = main(["completeness", str(path), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["verdict"] == "INCOMPLETE"
    assert "model" in payload["open"]


def test_hunt_downgrades_a_bounded_negative():
    result = HuntResult(target="t", model_coverage={"available": True, "gaps": []},
                        certificate={"exhaustive": False, "complete_to_depth": 2})
    line = result.verdict_line()
    assert line.startswith("INCOMPLETE"), line
    assert "search" in line


def test_hunt_exhaustive_negative_stays_honest_not_incomplete():
    result = HuntResult(target="t", model_coverage={"available": True, "gaps": []},
                        certificate={"exhaustive": True, "complete_to_depth": 4})
    line = result.verdict_line()
    assert line.startswith("NOT FOUND to depth 4"), line


def test_applicability_maps_a_signal_and_is_unknown_otherwise():
    assert "liquidation-bypass" in applicable_categories(["liquidate"])
    assert "oracle-manipulation" in applicable_categories(["latestRoundData"])
    assert applicable_categories(["nothing_here"]) is None


def test_class_dimension_opens_only_for_an_applicable_unmodelled_class():
    assert class_dimension(
        ("liquidation-bypass",),
        {"unmodelled_categories": ["liquidation-bypass"]},
    ).status == OPEN
    assert class_dimension(
        ("liquidation-bypass",), {"unmodelled_categories": []}
    ).status == CLOSED
    assert class_dimension(None).status == NOT_ATTEMPTED


def test_lead_ledger_closes_only_when_every_lead_is_adjudicated():
    report = {"flags": [{"rule": "r", "path": "p", "line": 1},
                        {"rule": "r", "path": "p", "line": 2}],
              "suppressed": ()}
    ledger = LeadLedger().decide("r:p:1", "proven")
    assert leads_dimension(report, ledger=ledger).status == OPEN
    ledger.decide("r:p:2", "dismissed")
    assert leads_dimension(report, ledger=ledger).status == CLOSED


def test_lead_ledger_rejects_an_invalid_decision():
    import pytest

    with pytest.raises(ValueError):
        LeadLedger().decide("r:p:1", "maybe")


def test_cli_search_dimension_actually_runs(tmp_path, capsys):
    path = tmp_path / "Safe.sol"
    path.write_text(
        "contract Safe { uint256 public x; function set(uint256 v) external {"
        " require(v < 10); x = v; } }",
        encoding="utf-8",
    )
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    search = next(d for d in payload["dimensions"] if d["key"] == "search")
    assert search["status"] in (CLOSED, OPEN)


def test_cli_require_triage_opens_on_an_unadjudicated_lead(tmp_path, capsys):
    path = tmp_path / "D.sol"
    path.write_text(
        'contract D { function f(address a) external {'
        ' (bool ok,) = a.delegatecall(""); require(ok); } }',
        encoding="utf-8",
    )
    from blackheart.cli import main

    code = main(["completeness", str(path), "--json", "--require-triage"])
    payload = json.loads(capsys.readouterr().out)
    leads = next(d for d in payload["dimensions"] if d["key"] == "leads")
    assert leads["status"] == OPEN
    assert code == 2


def test_class_confidence_distinguishes_modelled_from_exercised():
    summary = {"unmodelled_categories": []}
    assert class_confidence(("liquidation-bypass",), summary, ()) == {
        "liquidation-bypass": MODELLED}
    assert class_confidence(("liquidation-bypass",), summary,
                            ("liquidation-bypass",)) == {
        "liquidation-bypass": EXERCISED}
    assert class_confidence(
        ("liquidation-bypass",),
        {"unmodelled_categories": ["liquidation-bypass"]}, (),
    ) == {"liquidation-bypass": UNMODELLED}


def test_exercise_dimension_opens_only_when_modelled_but_not_exercised():
    summary = {"unmodelled_categories": []}
    assert exercise_dimension(("liquidation-bypass",), summary, (),
                              search_attempted=True).status == OPEN
    assert exercise_dimension(("liquidation-bypass",), summary,
                              ("liquidation-bypass",),
                              search_attempted=True).status == CLOSED
    assert exercise_dimension(("liquidation-bypass",), summary, (),
                              search_attempted=False).status == NOT_ATTEMPTED


def test_cli_marks_a_state_signal_modelled_but_not_exercised(tmp_path, capsys):
    path = tmp_path / "O.sol"
    path.write_text(
        "contract O { uint256 public oracle; uint256 public x;"
        " function set(uint256 v) external { x = v; } }",
        encoding="utf-8",
    )
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    exercise = next(d for d in payload["dimensions"] if d["key"] == "exercise")
    assert exercise["status"] == OPEN
    assert "oracle-manipulation" in exercise["evidence"]


def test_cli_marks_an_exercised_operation(tmp_path, capsys):
    path = tmp_path / "L.sol"
    path.write_text(
        "contract L { uint256 public x;"
        " function liquidate(uint256 v) external { x = v; } }",
        encoding="utf-8",
    )
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    exercise = next(d for d in payload["dimensions"] if d["key"] == "exercise")
    assert exercise["status"] == CLOSED


def test_branch_dimension_both_sided_vs_one_sided():
    both = {"branches": {"set": 1}, "hits": {"set": {0: [False, True]}},
            "exercised_ops": ["set"]}
    assert branch_dimension(both).status == CLOSED
    one = {"branches": {"set": 1}, "hits": {"set": {0: [True]}},
           "exercised_ops": ["set"]}
    assert branch_dimension(one).status == OPEN
    assert branch_dimension(None).status == NOT_ATTEMPTED
    assert branch_dimension({"branches": {}, "hits": {},
                             "exercised_ops": []}).status == NOT_ATTEMPTED


def test_cli_guard_is_both_sided_when_reachable(tmp_path, capsys):
    # ``if (v == 0) revert`` before any write is an operation-level
    # precondition, so its refusal path is tracked by the guard dimension (the
    # branch dimension covers conditional *effects*). The question is unchanged:
    # an outcome side that was never explored is not a closed result.
    path = tmp_path / "B.sol"
    path.write_text(
        "contract B { uint256 public x; function set(uint256 v) external {"
        " if (v == 0) { revert(); } x = v; } }",
        encoding="utf-8",
    )
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    guard = next(d for d in payload["dimensions"] if d["key"] == "guard")
    assert guard["status"] == CLOSED


def test_cli_branch_is_both_sided_when_reachable(tmp_path, capsys):
    path = tmp_path / "B2.sol"
    path.write_text(
        "contract B2 { uint256 public x; function set(uint256 v) external {"
        " if (v == 0) { x = 1; } else { x = 2; } } }",
        encoding="utf-8",
    )
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    branch = next(d for d in payload["dimensions"] if d["key"] == "branch")
    assert branch["status"] == CLOSED


def test_cli_branch_opens_when_one_side_is_unreachable(tmp_path, capsys):
    path = tmp_path / "U.sol"
    path.write_text(
        "contract U { uint256 public x; function set(uint256 v) external {"
        " if (v == 1000000) { revert(); } x = v; } }",
        encoding="utf-8",
    )
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    guard = next(d for d in payload["dimensions"] if d["key"] == "guard")
    assert guard["status"] == OPEN


def test_branch_dimension_reports_depth_limited_vs_unreached():
    base = {"branches": {"op": 1}, "hits": {"op": {0: [True]}},
            "exercised_ops": ["op"], "bound": 1}
    limited = dict(base, escalated={"bound": 2,
                                    "hits": {"op": {0: [False, True]}}})
    dim = branch_dimension(limited)
    assert dim.status == OPEN
    assert "depth-limited" in dim.evidence
    assert "2 > 1" in dim.evidence

    unreached = dict(base, escalated={"bound": 2, "hits": {"op": {0: [True]}}})
    dim2 = branch_dimension(unreached)
    assert dim2.status == OPEN
    assert "not reached even at the deeper bound" in dim2.evidence


def test_branch_dimension_names_the_bound_without_escalation():
    base = {"branches": {"op": 1}, "hits": {"op": {0: [True]}},
            "exercised_ops": ["op"], "bound": 1}
    dim = branch_dimension(base)
    assert dim.status == OPEN
    assert "within bound 1" in dim.evidence
    assert "--deepen" in dim.evidence


def test_cli_deepen_classifies_a_depth_limited_branch(tmp_path, capsys):
    path = tmp_path / "D.sol"
    path.write_text(
        "contract D { uint256 public x; function set(uint256 v) external { x = v; }"
        " function trigger() external { if (x == 1) { x = 2; } } }",
        encoding="utf-8",
    )
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1",
          "--deepen", "1"])
    payload = json.loads(capsys.readouterr().out)
    branch = next(d for d in payload["dimensions"] if d["key"] == "branch")
    assert branch["status"] == OPEN
    assert "depth-limited" in branch["evidence"]


def test_cli_deepen_classifies_an_unreached_branch(tmp_path, capsys):
    path = tmp_path / "U.sol"
    path.write_text(
        "contract U { uint256 public x; function set(uint256 v) external {"
        " if (v == 1000000) { revert(); } x = v; } }",
        encoding="utf-8",
    )
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2",
          "--deepen", "1"])
    payload = json.loads(capsys.readouterr().out)
    guard = next(d for d in payload["dimensions"] if d["key"] == "guard")
    assert guard["status"] == OPEN
    assert "one side only" in guard["evidence"]


def test_state_dimension_distinguishes_closed_from_bounded():
    assert state_dimension(None).status == NOT_ATTEMPTED
    closed = state_dimension({"complete_for_all_depths": True,
                              "method": "state-dedup", "states_reached": 4})
    assert closed.status == CLOSED
    assert "state space closed" in closed.evidence
    bounded = state_dimension({"exhaustive": True,
                               "complete_for_all_depths": False,
                               "complete_to_depth": 2})
    assert bounded.status == CLOSED
    assert "depth-bounded" in bounded.evidence
    assert "deeper sequence" in bounded.evidence
    truncated = state_dimension({"exhaustive": False,
                                 "truncated_reason": "budget"})
    assert truncated.status == OPEN
    assert "budget" in truncated.evidence


def test_search_dimension_names_the_state_space():
    closed = search_dimension({"exhaustive": True,
                               "complete_for_all_depths": True,
                               "method": "state-dedup",
                               "complete_to_depth": 2})
    assert "state space closed" in closed.evidence
    bounded = search_dimension({"exhaustive": True,
                                "complete_for_all_depths": False,
                                "complete_to_depth": 2})
    assert "state space not closed" in bounded.evidence


def test_cli_state_dedup_closes_the_space(tmp_path, capsys):
    path = tmp_path / "F.sol"
    path.write_text("contract F { uint256 public x; "
                    "function set(uint256 v) external { x = v; } }",
                    encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    state = next(d for d in payload["dimensions"] if d["key"] == "state")
    assert state["status"] == CLOSED
    assert "state space closed" in state["evidence"]


def test_cli_state_is_bounded_without_dedup(tmp_path, capsys):
    path = tmp_path / "F2.sol"
    path.write_text("contract F2 { uint256 public x; "
                    "function set(uint256 v) external { x = v; } }",
                    encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2",
          "--no-state-dedup"])
    payload = json.loads(capsys.readouterr().out)
    state = next(d for d in payload["dimensions"] if d["key"] == "state")
    assert state["status"] == CLOSED
    assert "depth-bounded" in state["evidence"]


def test_guard_dimension_distinguishes_both_sides_from_one():
    assert guard_dimension(None).status == NOT_ATTEMPTED
    assert guard_dimension({"guards": {}, "hits": {},
                            "exercised_ops": []}).status == NOT_ATTEMPTED
    closed = guard_dimension({"guards": {"set": 1},
                              "hits": {"set": {0: [False, True]}},
                              "exercised_ops": ["set"]})
    assert closed.status == CLOSED
    one = guard_dimension({"guards": {"set": 1},
                           "hits": {"set": {0: [False]}},
                           "exercised_ops": ["set"]})
    assert one.status == OPEN
    assert "one side" in one.evidence


def test_cli_guard_both_sides_is_closed(tmp_path, capsys):
    path = tmp_path / "G.sol"
    path.write_text("contract G { uint256 public x; "
                    "function set(uint256 v) external { require(v != 0); x = v; } }",
                    encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    guard = next(d for d in payload["dimensions"] if d["key"] == "guard")
    assert guard["status"] == CLOSED
    assert "both-sided" in guard["evidence"]


def test_cli_guard_never_passes_is_open(tmp_path, capsys):
    path = tmp_path / "G2.sol"
    path.write_text("contract G2 { uint256 public x; "
                    "function set(uint256 v) external "
                    "{ require(v == 1000000); x = v; } }",
                    encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    guard = next(d for d in payload["dimensions"] if d["key"] == "guard")
    assert guard["status"] == OPEN
    assert "one side" in guard["evidence"]


def test_cli_no_guard_is_not_attempted(tmp_path, capsys):
    path = tmp_path / "C.sol"
    path.write_text("contract C { uint256 public x; "
                    "function set(uint256 v) external { x = v; } }",
                    encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    guard = next(d for d in payload["dimensions"] if d["key"] == "guard")
    assert guard["status"] == NOT_ATTEMPTED


def test_search_dimension_opens_when_a_contract_was_skipped():
    wrapped = {"certificate": {"exhaustive": True, "complete_to_depth": 2,
                               "complete_for_all_depths": True},
               "contracts_total": 2, "contracts_searched": 1}
    dim = search_dimension(wrapped)
    assert dim.status == OPEN
    assert "1 of 2" in dim.evidence
    single = search_dimension({"exhaustive": True, "complete_to_depth": 2})
    assert single.status == CLOSED


def test_branch_and_guard_dimensions_open_when_a_contract_was_skipped():
    branch = branch_dimension({"branches": {"set": 1},
                               "hits": {"set": {0: [False, True]}},
                               "exercised_ops": ["set"],
                               "contracts_total": 2, "contracts_searched": 1})
    assert branch.status == OPEN
    assert "1 of 2" in branch.evidence
    guard = guard_dimension({"guards": {"set": 1},
                             "hits": {"set": {0: [False, True]}},
                             "exercised_ops": ["set"],
                             "contracts_total": 2, "contracts_searched": 1})
    assert guard.status == OPEN
    assert "1 of 2" in guard.evidence


def test_cli_searches_every_contract(tmp_path, capsys):
    path = tmp_path / "P.sol"
    path.write_text(
        "contract A { uint256 public x; "
        "function setA(uint256 v) external { x = v; } }\n"
        "contract B { uint256 public y; function setB(uint256 v) external "
        "{ require(v != 0); y = v; } }\n",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    search = next(d for d in payload["dimensions"] if d["key"] == "search")
    assert search["status"] == CLOSED
    guard = next(d for d in payload["dimensions"] if d["key"] == "guard")
    assert guard["status"] == CLOSED
    assert "2 contract(s)" in guard["evidence"]


def test_cli_searches_the_second_contract(tmp_path, capsys):
    # A has no guard; B's guard never passes. The union must name B, which proves
    # the second contract was searched rather than skipped.
    path = tmp_path / "P2.sol"
    path.write_text(
        "contract A { uint256 public x; "
        "function setA(uint256 v) external { x = v; } }\n"
        "contract B { uint256 public y; function setB(uint256 v) external "
        "{ require(v == 1000000); y = v; } }\n",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    guard = next(d for d in payload["dimensions"] if d["key"] == "guard")
    assert guard["status"] == OPEN
    assert "B" in guard["evidence"]


def test_composition_dimension_reports_edges_and_errors():
    assert composition_dimension(None).status == NOT_ATTEMPTED
    assert composition_dimension({"edges": [], "unresolved": []}).status == NOT_ATTEMPTED
    open_ = composition_dimension({
        "edges": [{"caller": "A"}],
        "unresolved": [{"caller": "A", "caller_op": "f", "receiver": "X",
                        "callee_op": "g", "reason": "unknown"}],
    })
    assert open_.status == OPEN
    assert "unresolved" in open_.evidence
    err = composition_dimension({"edges": [{"caller": "A"}],
                                 "unresolved": [], "error": "boom"})
    assert err.status == OPEN
    assert "boom" in err.evidence
    blocked = composition_dimension({"edges": [], "unresolved": [],
                                     "error": "duplicate names"})
    assert blocked.status == OPEN
    assert "duplicate names" in blocked.evidence
    inherited = composition_dimension({
        "edges": [], "unresolved": [],
        "inheritance": [{"contract": "A", "base": "Base"}],
        "coverage": {"gaps": []},
        "certificate": {"exhaustive": True, "complete_to_depth": 2}})
    assert inherited.status == CLOSED
    assert "A is Base" in inherited.evidence
    missing_base = composition_dimension({
        "edges": [], "unresolved": [],
        "unresolved_bases": [{"contract": "A", "base": "Missing"}]})
    assert missing_base.status == OPEN
    assert "A is Missing" in missing_base.evidence
    closed = composition_dimension({
        "edges": [{"caller": "A"}], "unresolved": [],
        "coverage": {"gaps": []},
        "certificate": {"exhaustive": True, "complete_to_depth": 2}})
    assert closed.status == CLOSED
    assert "depth 2" in closed.evidence
    trunc = composition_dimension({
        "edges": [{"caller": "A"}], "unresolved": [],
        "coverage": {"gaps": []},
        "certificate": {"exhaustive": False,
                        "truncated_reason": "max sequences"}})
    assert trunc.status == OPEN
    assert "max sequences" in trunc.evidence


def test_cli_composes_a_cross_contract_edge(tmp_path, capsys):
    path = tmp_path / "C.sol"
    path.write_text(
        "contract B { uint256 public y; "
        "function ping(uint256 v) external { y = v; } }\n"
        "contract A { B public b; "
        "function callB(uint256 v) external { b.ping(v); } }\n",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    assert comp["status"] == CLOSED
    assert "1 cross-contract edge" in comp["evidence"]
    model = next(d for d in payload["dimensions"] if d["key"] == "model")
    assert model["status"] == CLOSED


def test_cli_composition_opens_on_an_unresolved_edge(tmp_path, capsys):
    path = tmp_path / "U.sol"
    path.write_text(
        "interface IThing { function ping() external; }\n"
        "contract A { uint256 public x; "
        "function f(address t) external { IThing(t).ping(); x = 1; } }\n",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    assert comp["status"] == OPEN
    assert "unresolved" in comp["evidence"]


def test_cli_composes_across_files(tmp_path, capsys):
    (tmp_path / "B.sol").write_text(
        "contract B { uint256 public y; "
        "function ping(uint256 v) external { y = v; } }",
        encoding="utf-8")
    (tmp_path / "A.sol").write_text(
        "contract A { B public b; "
        "function callB(uint256 v) external { b.ping(v); } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(tmp_path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    assert comp["status"] == CLOSED
    assert "1 cross-contract edge" in comp["evidence"]


def test_cli_opens_on_duplicate_contract_names(tmp_path, capsys):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "Token.sol").write_text(
        "contract Token { uint256 public x; "
        "function set(uint256 v) external { x = v; } }",
        encoding="utf-8")
    (tmp_path / "b" / "Token.sol").write_text(
        "contract Token { uint256 public z; "
        "function put(uint256 v) external { z = v; } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(tmp_path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    assert comp["status"] == OPEN
    assert "duplicate" in comp["evidence"]
    assert "Token" in comp["evidence"]


def test_cli_composes_a_file_with_its_imports(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "B.sol").write_text(
        "contract B { uint256 public y; "
        "function ping(uint256 v) external { y = v; } }",
        encoding="utf-8")
    (tmp_path / "src" / "A.sol").write_text(
        'import "./B.sol";\n'
        "contract A { B public b; "
        "function callB(uint256 v) external { b.ping(v); } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(tmp_path / "src" / "A.sol"),
          "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    assert comp["status"] == CLOSED
    assert "1 cross-contract edge" in comp["evidence"]
    model = next(d for d in payload["dimensions"] if d["key"] == "model")
    assert model["status"] == CLOSED


def test_cli_file_entry_excludes_unrelated_duplicates(tmp_path, capsys):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "Token.sol").write_text(
        "contract Token { uint256 public x; "
        "function set(uint256 v) external { x = v; } }",
        encoding="utf-8")
    (tmp_path / "b" / "Token.sol").write_text(
        "contract Token { uint256 public z; "
        "function put(uint256 v) external { z = v; } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(tmp_path / "a" / "Token.sol"),
          "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    # The entry's closure is just a/Token.sol, so b/Token.sol is excluded and
    # there is nothing to compose -- not a duplicate-name refusal.
    assert comp["status"] == NOT_ATTEMPTED


def test_cli_opens_on_an_unresolved_import(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text(
        'import "./Missing.sol";\n'
        "contract A { uint256 public x; "
        "function set(uint256 v) external { x = v; } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(tmp_path / "src" / "A.sol"),
          "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    model = next(d for d in payload["dimensions"] if d["key"] == "model")
    assert model["status"] == OPEN
    assert "unresolved-import" in model["evidence"]
    assert "./Missing.sol" in model["evidence"]
    assert "A.sol:1" in model["evidence"]


def test_dependency_closure_carries_the_import_line():
    from blackheart.ingest.solc import _dependency_closure

    files = {"src/A.sol": '// header\nimport "./Missing.sol";\ncontract A {}'}
    closure, unresolved = _dependency_closure(
        files, ["src/A.sol"], [], None, (), with_locations=True)
    assert closure == ["src/A.sol"]
    assert unresolved == [{"spec": "./Missing.sol", "path": "src/A.sol",
                           "line": 2}]


def test_cli_composes_a_dependency_import(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "Dep.sol").write_text(
        "contract Dep { uint256 public y; "
        "function ping(uint256 v) external { y = v; } }",
        encoding="utf-8")
    (tmp_path / "src" / "A.sol").write_text(
        'import "../lib/Dep.sol";\n'
        "contract A { Dep public d; "
        "function callDep(uint256 v) external { d.ping(v); } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(tmp_path / "src" / "A.sol"),
          "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    assert comp["status"] == CLOSED
    assert "1 cross-contract edge" in comp["evidence"]
    model = next(d for d in payload["dimensions"] if d["key"] == "model")
    assert model["status"] == CLOSED


def test_import_closure_loads_only_the_imported_dependency(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "Dep.sol").write_text("contract Dep {}", encoding="utf-8")
    (tmp_path / "lib" / "Unused.sol").write_text("contract Unused {}",
                                                  encoding="utf-8")
    (tmp_path / "src" / "A.sol").write_text(
        'import "../lib/Dep.sol";\ncontract A {}', encoding="utf-8")
    from blackheart.ingest.solc import import_closure_with_dependencies

    files = {"A.sol": (tmp_path / "src" / "A.sol").read_text(encoding="utf-8")}
    _, _, loaded = import_closure_with_dependencies(
        files, ["A.sol"], [], tmp_path / "src", ())
    assert "../lib/Dep.sol" in loaded
    assert not any(key.endswith("Unused.sol") for key in loaded)


def test_cli_names_an_inheritance_edge(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "Base.sol").write_text(
        "contract Base { uint256 public x; "
        "function setX(uint256 v) external { x = v; } }",
        encoding="utf-8")
    (tmp_path / "src" / "A.sol").write_text(
        'import "../lib/Base.sol";\n'
        "contract A is Base { "
        "function setY(uint256 v) external { x = v; } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(tmp_path / "src" / "A.sol"),
          "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    assert comp["status"] == CLOSED
    assert "A is Base" in comp["evidence"]


def test_cli_opens_on_a_base_outside_the_model(tmp_path, capsys):
    (tmp_path / "U.sol").write_text(
        "contract A is Missing { uint256 public x; "
        "function setX(uint256 v) external { x = v; } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(tmp_path / "U.sol"),
          "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    comp = next(d for d in payload["dimensions"] if d["key"] == "composition")
    assert comp["status"] == OPEN
    assert "A is Missing" in comp["evidence"]


VYPER_VAULT = """# @version ^0.3.0
balanceOf: public(HashMap[address, uint256])

@external
def deposit(amount: uint256):
    self.balanceOf[msg.sender] += amount

@external
def withdraw(amount: uint256):
    self.balanceOf[msg.sender] -= amount
"""

VYPER_LOOP = """# @version ^0.3.0
balanceOf: public(HashMap[address, uint256])

@external
def loop():
    for i in range(10):
        self.balanceOf[msg.sender] += 1
"""


def test_cli_completes_a_vyper_module(tmp_path, capsys):
    path = tmp_path / "Vault.vy"
    path.write_text(VYPER_VAULT, encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "COMPLETE"
    dims = {d["key"]: d for d in payload["dimensions"]}
    assert dims["language"]["status"] == CLOSED
    assert "vyper scanner" in dims["language"]["evidence"]
    assert dims["model"]["status"] == CLOSED


def test_cli_opens_on_an_unmodelled_vyper_construct(tmp_path, capsys):
    path = tmp_path / "Loop.vy"
    path.write_text(VYPER_LOOP, encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "INCOMPLETE"
    model = next(d for d in payload["dimensions"] if d["key"] == "model")
    assert model["status"] == OPEN
    assert "loop" in model["evidence"]


def test_cli_closes_intake_on_a_readable_file(tmp_path, capsys):
    path = tmp_path / "Good.sol"
    path.write_text(
        "contract X { uint256 public x; "
        "function s(uint256 v) external { x = v; } }",
        encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "COMPLETE"
    intake = next(d for d in payload["dimensions"] if d["key"] == "intake")
    assert intake["status"] == CLOSED
    assert "COMPLETE" in intake["evidence"]


def test_cli_opens_intake_on_a_binary_source(tmp_path, capsys):
    (tmp_path / "Good.sol").write_text(
        "contract X { uint256 public x; "
        "function s(uint256 v) external { x = v; } }",
        encoding="utf-8")
    (tmp_path / "Bad.sol").write_bytes(b"\x00\x01\x02contract Bad{}")
    from blackheart.cli import main

    main(["completeness", str(tmp_path), "--json", "--search", "--depth", "1"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "INCOMPLETE"
    intake = next(d for d in payload["dimensions"] if d["key"] == "intake")
    assert intake["status"] == OPEN


SYMBOLIC_MAPPING = """contract M {
    mapping(address => uint256) public bal;
    function dep(uint256 v) external { bal[msg.sender] += v; }
}
"""

SYMBOLIC_STRUCT_ARRAY = """contract A {
    struct P { uint256 x; }
    P[] public ps;
    function setX(uint256 i, uint256 v) external { ps[i].x = v; }
}
"""


def test_cli_symbolic_closes_on_a_modelled_mapping(tmp_path, capsys):
    path = tmp_path / "M.sol"
    path.write_text(SYMBOLIC_MAPPING, encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2",
          "--symbolic"])
    payload = json.loads(capsys.readouterr().out)
    dims = {d["key"]: d for d in payload["dimensions"]}
    assert dims["symbolic"]["status"] == CLOSED
    assert payload["verdict"] == "COMPLETE"


def test_cli_symbolic_opens_on_an_unsupported_construct(tmp_path, capsys):
    path = tmp_path / "A.sol"
    path.write_text(SYMBOLIC_STRUCT_ARRAY, encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "2",
          "--symbolic"])
    payload = json.loads(capsys.readouterr().out)
    dims = {d["key"]: d for d in payload["dimensions"]}
    assert payload["verdict"] == "INCOMPLETE"
    assert dims["model"]["status"] == CLOSED
    assert dims["symbolic"]["status"] == OPEN
    assert "setX" in dims["symbolic"]["evidence"]


RUST_ANCHOR = """use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        instructions::withdraw(ctx, amount)
    }
}

pub mod instructions {
    use super::*;
    pub fn cpi_unsafe(ctx: Context<Guard>) -> Result<()> {
        let ix = 0;
        invoke(&ix, &[])?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: UncheckedAccount<'info>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct Guard<'info> {
    pub authority: Signer<'info>,
}
"""

GO_KEEPER = """package keeper

import "time"

type MsgSet struct{ Value uint64 }

func (k Keeper) Handle(msg *MsgSet) error {
k.store[msg.Value] = time.Now().Unix()
return nil
}
"""


def test_cli_reports_rust_leads_but_no_model(tmp_path, capsys):
    path = tmp_path / "demo.rs"
    path.write_text(RUST_ANCHOR, encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json"])
    payload = json.loads(capsys.readouterr().out)
    dims = {d["key"]: d for d in payload["dimensions"]}
    assert payload["verdict"] == "PARTIAL"
    assert "rust scanner" in dims["language"]["evidence"]
    assert dims["model"]["status"] == NOT_ATTEMPTED
    assert dims["leads"]["status"] == CLOSED
    assert "0 lead(s)" not in dims["leads"]["evidence"]


def test_cli_reports_go_leads_but_no_model(tmp_path, capsys):
    path = tmp_path / "keeper.go"
    path.write_text(GO_KEEPER, encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json"])
    payload = json.loads(capsys.readouterr().out)
    dims = {d["key"]: d for d in payload["dimensions"]}
    assert payload["verdict"] == "PARTIAL"
    assert "go scanner" in dims["language"]["evidence"]
    assert dims["model"]["status"] == NOT_ATTEMPTED
    assert dims["leads"]["status"] == CLOSED


EXEC_CONTRACT = """contract X {
    uint256 public x;
    function s(uint256 v) external { x = v; }
}
"""


def test_cli_execution_closes_on_an_anvil_record(tmp_path, capsys):
    path = tmp_path / "X.sol"
    path.write_text(EXEC_CONTRACT, encoding="utf-8")
    record = tmp_path / "anvil.json"
    record.write_text('{"executed_on_chain": true, "engine": "anvil"}',
                      encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1",
          "--exec-record", str(record)])
    payload = json.loads(capsys.readouterr().out)
    dims = {d["key"]: d for d in payload["dimensions"]}
    assert dims["execution"]["status"] == CLOSED
    assert "anvil" in dims["execution"]["evidence"]
    assert payload["verdict"] == "COMPLETE"


def test_cli_execution_opens_on_a_local_model_record(tmp_path, capsys):
    path = tmp_path / "X.sol"
    path.write_text(EXEC_CONTRACT, encoding="utf-8")
    record = tmp_path / "evm.json"
    record.write_text('{"executed_on_chain": false, "engine": "evmworld"}',
                      encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1",
          "--exec-record", str(record)])
    payload = json.loads(capsys.readouterr().out)
    dims = {d["key"]: d for d in payload["dimensions"]}
    assert payload["verdict"] == "INCOMPLETE"
    assert dims["execution"]["status"] == OPEN
    assert "not a chain" in dims["execution"]["evidence"]


def test_cli_execution_opens_on_an_unreadable_record(tmp_path, capsys):
    path = tmp_path / "X.sol"
    path.write_text(EXEC_CONTRACT, encoding="utf-8")
    from blackheart.cli import main

    main(["completeness", str(path), "--json", "--search", "--depth", "1",
          "--exec-record", str(tmp_path / "none.json")])
    payload = json.loads(capsys.readouterr().out)
    dims = {d["key"]: d for d in payload["dimensions"]}
    assert payload["verdict"] == "INCOMPLETE"
    assert dims["execution"]["status"] == OPEN
    assert "unreadable-record" in dims["execution"]["evidence"]


def test_a_missing_path_is_refused_not_reported_clean(tmp_path):
    # A mistyped path used to produce a report whose model dimension read CLOSED
    # on an empty model. A path that does not exist is a refusal, not a result.
    from blackheart.cli import main

    assert main(["completeness", str(tmp_path / "Controller.vy")]) == 2


def test_an_empty_model_is_not_a_closed_model():
    from blackheart.completeness import model_dimension

    dim = model_dimension(
        {"available": True, "gaps": [], "summary": {"reachable_functions": 0}})
    assert dim.status == OPEN
    assert "nothing to model" in dim.evidence
