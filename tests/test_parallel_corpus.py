"""Parallel batches preserve order; the corpus deduplicates and verifies."""

from __future__ import annotations

import time

from blackheart.corpus import CorpusStore, input_key
from blackheart.parallel import map_parallel, successful


def test_parallel_results_keep_input_order():
    def worker(value):
        time.sleep(0.01 * (3 - value))
        return value * 10

    outcomes = map_parallel([0, 1, 2], worker, workers=3)
    assert [o.value for o in outcomes] == [0, 10, 20]
    assert all(o.ok for o in outcomes)


def test_one_failure_does_not_cancel_the_batch():
    def worker(value):
        if value == 1:
            raise ValueError("boom")
        return value

    outcomes = map_parallel([0, 1, 2], worker, workers=2)
    assert [o.ok for o in outcomes] == [True, False, True]
    assert "boom" in outcomes[1].error
    assert successful(outcomes) == [0, 2]


def test_empty_batch_is_empty():
    assert map_parallel([], lambda x: x) == []


def test_corpus_deduplicates_by_input_identity(tmp_path):
    store = CorpusStore(tmp_path / "corpus.jsonl")
    first = store.add({"target": "A", "op": "mint"}, verdict="PASS",
                      result={"profit": 1})
    second = store.add({"op": "mint", "target": "A"}, verdict="FAIL")
    assert first.new
    assert not second.new
    assert second.verdict == "PASS"
    assert store.get({"target": "A", "op": "mint"}).payload == {"profit": 1}
    assert len(store.all()) == 1
    assert store.verify_integrity()["ok"]


def test_corpus_input_key_is_order_independent():
    assert input_key({"a": 1, "b": 2}) == input_key({"b": 2, "a": 1})
