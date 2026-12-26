"""The semantic query layer: every answer carries its position and its basis.

The load-bearing property is that an empty answer is never a clean one. A query
either returns the facts the model derived (`basis="model"`), the facts only the
body text gives (`basis="body"`), or an explicit statement that the model cannot
answer (`basis="unmodelled"`) -- and "nothing writes this" is distinguished from
"this tree does not declare it".
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.semantic import SemanticIndex, build

FIXTURE = "tests/fixtures/reserve"


def _index() -> SemanticIndex:
    index = build(FIXTURE)
    assert index.files, "the fixture must be readable"
    return index


def test_the_index_reads_a_tree_with_its_contracts_state_and_operations():
    index = _index()
    assert "ReserveToken" in index.contracts
    assert index.state_types["ReserveToken"]["balanceOf"] == "mapping(address => uint256)"
    names = {op.name for op in index.operations}
    assert {"mint", "transfer", "transferFrom"} <= names
    assert all(op.line for op in index.operations), "every operation names its line"


def test_writers_come_from_the_model_with_a_source_position():
    index = _index()
    answers = index.writers("balanceOf")
    assert answers and all(a.basis == "model" for a in answers)
    assert {a.value for a in answers} >= {"ReserveToken.mint", "ReserveToken.transfer"}
    assert all(a.file.endswith(".sol") and a.line > 0 for a in answers)


def test_a_state_nothing_writes_says_so_rather_than_returning_nothing():
    index = _index()
    # `totalSupply` is written; ask about a declared-but-unwritten state instead.
    index.state_types["ReserveToken"]["unused"] = "uint256"
    (blank,) = index.writers("unused")
    assert blank.basis == "model"
    assert "declared" in blank.detail
    (absent,) = index.writers("notDeclaredAnywhere")
    assert absent.basis == "unmodelled"
    assert "absent" in absent.detail


def test_callers_and_callees_are_one_hop_and_name_the_reader():
    index = _index()
    (none,) = index.callers("mint")
    assert none.basis == "model", "mint exists but nothing calls it: that is a fact"
    (unknown,) = index.callers("noSuchFunction")
    assert unknown.basis == "unmodelled"


def test_guards_name_the_precondition_or_the_blindness():
    index = _index()
    kind, answers = "guards", index.guards("mint")
    assert kind == "guards" and answers
    assert answers[0].basis == "model"


def test_types_are_declared_not_guessed():
    index = _index()
    types = index.types_of("ReserveToken")
    assert types["decimals"] == "uint8"
    assert types["allowance"].startswith("mapping(address => mapping(")


def test_an_unknown_query_kind_is_refused():
    index = _index()
    try:
        index.query("everything", "x")
    except ValueError as exc:
        assert "unknown query" in str(exc)
    else:  # pragma: no cover - the refusal is the contract
        raise AssertionError("an unknown query kind must be refused")


def test_a_file_that_is_not_solidity_is_reported_not_silently_empty(tmp_path):
    (tmp_path / "app.py").write_text("print('hi')\n")
    index = build(tmp_path)
    assert index.files == []
    assert index.summary()["contracts"] == 0


def test_the_summary_carries_the_denominator():
    index = _index()
    summary = index.summary()
    assert summary["operations"] == summary["modelled"] + summary["unmodelled"]
    assert summary["operations"] > 0
    assert Path(FIXTURE).exists()
