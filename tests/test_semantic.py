"""Semantic recall ranks by meaning-bearing terms, not exact wording."""

from __future__ import annotations

import json

from blackheart.cli import main
from blackheart.learning.semantic import BM25Index, SemanticMemory, record_text


def _docs() -> list[dict]:
    return [
        {"finding_id": "F-1", "title": "Reentrancy in withdraw",
         "summary": "recursive external call before balance update lets the caller "
                    "drain the vault",
         "category": "reentrancy", "status": "CONFIRMED", "target": "vault"},
        {"finding_id": "F-2", "title": "Oracle price manipulation",
         "summary": "spot price read from a thin pool can be moved with a flash loan",
         "category": "oracle", "status": "UNCONFIRMED", "target": "lending"},
        {"finding_id": "F-3", "title": "Unchecked return value",
         "summary": "a failed token transfer is ignored and the balance is credited",
         "category": "silent-transfer", "status": "DISPROVEN", "target": "vault"},
    ]


def test_bm25_ranks_the_semantic_match_first():
    index = BM25Index()
    for doc in _docs():
        index.add(doc["finding_id"], record_text(doc), doc)
    hits = index.search("recursive call drains balance", k=3)
    assert hits and hits[0].doc_id == "F-1"
    assert hits[0].score > 0


def test_empty_query_or_index_returns_nothing():
    index = BM25Index()
    assert index.search("anything") == []
    index.add("a", "reentrancy")
    assert index.search("   ") == []


def test_replacing_a_document_updates_the_index():
    index = BM25Index()
    index.add("a", "reentrancy in withdraw")
    index.add("a", "oracle manipulation")
    assert index.search("reentrancy") == []
    assert index.search("oracle")[0].doc_id == "a"
    assert len(index) == 1


def test_persistence_roundtrip(tmp_path):
    memory = SemanticMemory(tmp_path / "index.jsonl")
    memory.index_records(_docs())
    memory.save()

    loaded = SemanticMemory(tmp_path / "index.jsonl")
    assert len(loaded.index) == 3
    assert loaded.search("flash loan oracle")[0].doc_id == "F-2"


def test_index_records_skips_empty_text():
    memory = SemanticMemory()
    assert memory.index_records([{"finding_id": "empty"}]) == 0
    assert memory.index_records(_docs()) == 3


def test_semantic_cli_index_and_search(tmp_path, capsys):
    source = tmp_path / "findings.json"
    source.write_text(json.dumps(_docs()), encoding="utf-8")
    index = tmp_path / "index.jsonl"

    rc = main(["semantic", "index", "--input", str(source), "--out", str(index)])
    out = capsys.readouterr().out
    assert rc == 0 and "indexed=3" in out and index.exists()

    rc = main(["semantic", "search", "--index", str(index),
               "--query", "recursive balance drain", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload[0]["doc_id"] == "F-1"
