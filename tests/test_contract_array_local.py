"""Acceptance bar for an array of contract references copied from state.

``CToken[] memory assets = accountAssets[who];`` is how every Compound fork
writes ``exitMarket`` and ``getAssetsIn``. The local was refused because it is
not ``new T[](n)``, which took the whole function down with it -- a miss, not a
clean result.

The model binds the array at ``MAX_ARRAY`` elements (an array in the model never
holds more, and the caller's list length is not in the source: a declared
over-approximation, exactly like ``new T[](n)`` at that length) and records the
element *type*, because the element's type is what names the code a call on
``assets[i]`` runs. A value array or a struct array is still refused: modelling
its elements as zeros would invent values.
"""

from __future__ import annotations

from blackheart.ingest.callgraph import infer_calls
from blackheart.ingest.model_coverage import EXTERNAL, LINKED, coverage_for_contract
from blackheart.ingest.solidity import scan_source, tree_registry
from blackheart.ingest.synthesize import MAX_ARRAY, synthesize

SOURCE = """
pragma solidity 0.8.20;

contract CToken {
    uint256 public totalBorrows;
    function updateCompBorrowIndex() external { totalBorrows += 1; }
    function balanceOf(address a) external view returns (uint256) { return 0; }
}

contract Comptroller {
    mapping(address => CToken[]) public accountAssets;
    mapping(address => uint256[]) public pending;
    uint256 public totalSupply;

    struct Entry { uint256 amount; }
    mapping(address => Entry[]) public entries;

    function exitMarket() external {
        CToken[] memory assets = accountAssets[msg.sender];
        for (uint256 i = 0; i < assets.length; i++) {
            assets[i].updateCompBorrowIndex();
        }
        totalSupply -= 1;
    }

    function valueArrayGap() external {
        uint256[] memory ids = pending[msg.sender];
        totalSupply -= ids.length;
    }

    function structArrayGap() external {
        Entry[] memory rows = entries[msg.sender];
        totalSupply -= rows.length;
    }
}
"""


def _registry():
    return tree_registry(scan_source(SOURCE, "Assets.sol"))


def test_an_array_of_contracts_copied_from_state_is_modelled() -> None:
    registry = _registry()
    contract = registry["Comptroller"]
    _target, report = synthesize(contract, registry=registry)
    assert "exitMarket" in report.modelled_ops
    assert not [s for s in report.unmodelled_statements if "accountAssets" in s]


def test_the_bound_is_the_model_array_bound_and_is_declared() -> None:
    registry = _registry()
    contract = registry["Comptroller"]
    target, _report = synthesize(contract, registry=registry)
    op = next(m for m in target.op_models() if m.name == "exitMarket")
    bound = next(e for e in op.effects
                 if e.kind == "assign" and e.target == "assets")
    assert bound.value == ("newarray", ("num", MAX_ARRAY))


def test_the_element_type_names_the_callee() -> None:
    registry = _registry()
    contract = registry["Comptroller"]
    target, _report = synthesize(contract, registry=registry)
    op = next(m for m in target.op_models() if m.name == "exitMarket")
    assert {call.receiver for call in op.calls} == {"CToken"}


def test_the_callgraph_sees_an_indexed_receiver() -> None:
    registry = _registry()
    graph = infer_calls(registry)
    assert ("Comptroller", "exitMarket", "CToken", "updateCompBorrowIndex") in {
        (edge.caller, edge.caller_op, edge.callee, edge.callee_op)
        for edge in graph.edges
    }


def test_a_single_contract_ledger_keeps_the_link_as_a_gap() -> None:
    registry = _registry()
    contract = registry["Comptroller"]
    target, report = synthesize(contract, registry=registry)
    coverage = coverage_for_contract(contract, report, target, tree=registry)
    edges = [edge for edge in coverage.call_edges
             if edge.callee_op == "updateCompBorrowIndex"]
    assert edges and all(edge.status == LINKED for edge in edges)
    assert all(edge.status != EXTERNAL for edge in edges)
    # A lone contract cannot move the callee's state, so the ledger stays a gap.
    assert not coverage.complete


def test_a_value_array_local_is_still_refused() -> None:
    registry = _registry()
    contract = registry["Comptroller"]
    _target, report = synthesize(contract, registry=registry)
    assert "valueArrayGap" not in report.modelled_ops
    assert any("pending" in statement for statement in report.unmodelled_statements)


def test_a_struct_array_local_is_still_refused() -> None:
    registry = _registry()
    contract = registry["Comptroller"]
    _target, report = synthesize(contract, registry=registry)
    assert "structArrayGap" not in report.modelled_ops
    assert any("entries" in statement for statement in report.unmodelled_statements)
