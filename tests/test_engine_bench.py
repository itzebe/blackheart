"""The engine bench and the health series: measurement, not impression.

What is load-bearing here:

* recall is scored only for cases an engine was **expected** on, and an engine
  that was never run is ``not_run`` -- a measurement that did not happen is not a
  miss;
* a control case where an engine reports the labelled class is a **false
  positive**, while any other category on a control is counted as ``noise`` (real
  reports, wrong class) rather than silently dropped;
* ``unique`` counts clusters only one engine reported, so "what does this engine
  add" is a number;
* the health series records transitions, and a move into an unusable state is a
  ``REGRESSED`` with its timestamp.
"""

from __future__ import annotations

import json

from blackheart.engines.bench import (
    BenchCase,
    load_corpus,
    measured_from,
    run_bench,
    store,
)
from blackheart.engines.contract import (
    Capability,
    EngineAdapter,
    EngineState,
    ExecutionMetadata,
    ExecutionResult,
    Health,
)
from blackheart.engines import health as eng_health
from blackheart.engines.schema import NormalizedFinding


def _finding(engine: str, category: str, location: str = "app.py:18") -> NormalizedFinding:
    return NormalizedFinding(
        target_id="bench", component="app", category=category,
        description=f"{category} reported by {engine}", source_engine=engine,
        severity="high", source_location=location).finalize()


class _Fake(EngineAdapter):
    """Reports a fixed set of findings; deterministic, so scoring is exact."""

    def __init__(self, workspace, name, findings=(), state=EngineState.INSTALLED):
        super().__init__(workspace)
        self.name = name
        self._findings = list(findings)
        self._state = state

    def target_types(self):
        return ("solidity-project", "python-project")

    def inspect_capabilities(self):
        return [Capability("static-analysis", "static", True)]

    def verify_health(self):
        return Health(self._state, version="1.0")

    def execute_scan(self, target, **options):
        return ExecutionResult(ExecutionMetadata(
            self.name, "1.0", [], str(self.workspace), "t", target=target,
            state=EngineState.COMPLETED))

    def normalize_findings(self, result):
        return list(self._findings)


def _corpus(tmp_path):
    """Two cases (one vulnerable, one control) with a manifest."""
    (tmp_path / "vuln").mkdir()
    (tmp_path / "safe").mkdir()
    (tmp_path / "vuln" / "a.sol").write_text("// vulnerable\n")
    (tmp_path / "safe" / "a.sol").write_text("// control\n")
    (tmp_path / "manifest.json").write_text(json.dumps({
        "corpus": "unit-corpus",
        "cases": [
            {"name": "vuln", "target": "vuln", "classes": ["reentrancy"],
             "engines_expected": ["hit", "miss", "absent"]},
            {"name": "safe", "target": "safe", "classes": ["reentrancy"],
             "control": True, "control_of": "vuln"},
        ],
    }))
    return load_corpus(tmp_path)


def test_recall_counts_only_declared_cases_and_unrun_engines_are_not_misses(tmp_path):
    corpus, cases = _corpus(tmp_path)
    adapters = [
        _Fake(tmp_path / "w", "hit", [_finding("hit", "reentrancy")]),
        _Fake(tmp_path / "w", "miss", []),
    ]
    result = run_bench(cases, adapters, root=tmp_path, corpus=corpus)
    scores = {s.engine: s for s in result.scores}
    assert scores["hit"].hits == 1 and scores["hit"].recall == 1.0
    assert scores["miss"].misses == 1 and scores["miss"].recall == 0.0
    assert scores["absent"].not_run == 1 and scores["absent"].cases_expected == 0
    assert any("MISS: miss did not report 'reentrancy'" in n for n in result.notes)


def test_a_control_case_catches_the_false_positive_without_hiding_the_noise(tmp_path):
    corpus, cases = _corpus(tmp_path)
    adapters = [
        _Fake(tmp_path / "w", "hit", [_finding("hit", "reentrancy")]),
        _Fake(tmp_path / "w", "noisy", [_finding("noisy", "reentrancy"),
                                        _finding("noisy", "style", "a.sol:2")]),
    ]
    result = run_bench(cases, adapters, root=tmp_path, corpus=corpus)
    scores = {s.engine: s for s in result.scores}
    assert scores["noisy"].false_positives == 1
    assert scores["noisy"].noise >= 1, "a wrong-class report is kept as noise"
    assert result.controls == 1
    assert result.safe_control_accuracy == 0.0


def test_unique_discoveries_and_duplicate_rate_are_measured_from_clusters(tmp_path):
    corpus, cases = _corpus(tmp_path)
    # `hit` and `mirror` report the same root cause: one cluster, no unique gain.
    adapters = [
        _Fake(tmp_path / "w", "hit", [_finding("hit", "reentrancy")]),
        _Fake(tmp_path / "w", "mirror", [_finding("mirror", "reentrancy")]),
    ]
    result = run_bench(cases, adapters, root=tmp_path, corpus=corpus)
    # Two engines report one root cause on the vulnerable case and on the control,
    # so four raw findings collapse into two clusters.
    assert result.raw_findings == 4
    assert result.clusters == 2
    assert result.duplicate_rate == 0.5
    assert result.unique.get("mirror", 0) == 0, "a repeated finding is not a discovery"


def test_a_stored_result_carries_the_routing_evidence(tmp_path):
    corpus, cases = _corpus(tmp_path)
    adapters = [_Fake(tmp_path / "w", "hit", [_finding("hit", "reentrancy")])]
    result = run_bench(cases, adapters, root=tmp_path, corpus=corpus)
    path = store(result, tmp_path / "bench.json")
    assert measured_from(path) == {"hit": {"reentrancy"}}
    assert measured_from(tmp_path / "missing.json") == {}


def test_an_unlabelled_case_is_refused(tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps(
        {"cases": [{"name": "x", "target": "x"}]}))
    try:
        load_corpus(tmp_path)
    except ValueError as exc:
        assert "declares no class" in str(exc)
    else:  # pragma: no cover - the refusal is the contract
        raise AssertionError("an unlabelled case must be refused")


def test_the_repository_corpus_is_labelled_and_has_controls():
    corpus, cases = load_corpus("benchmarks/engines")
    assert corpus == "blackheart-in-repo-engine-bench-v2"
    assert sum(1 for c in cases if c.control) >= 2
    assert all(c.classes for c in cases)
    for case in cases:
        if case.control:
            assert case.control_of, f"control {case.name} names what it guards"
    # The corpus covers source, symbolic, bytecode-only and economic cases: a
    # benchmark that only reads source trees cannot measure the engines that run
    # on what a source tree does not have.
    runners = {c.runner for c in cases if c.runner}
    assert {"evm-fuzz", "reverse", "market"} <= runners


def test_a_check_case_is_scored_like_an_engine(tmp_path):
    """A runner case reports an engine row: hit, miss and control are the same."""
    import json as _json

    (tmp_path / "cases" / "good").mkdir(parents=True)
    (tmp_path / "cases" / "same").mkdir(parents=True)
    left = "600060005260206000f3"
    right = "600060005260206000f4"
    (tmp_path / "cases" / "good" / "vulnerable.hex").write_text(left)
    (tmp_path / "cases" / "good" / "guarded.hex").write_text(right)
    (tmp_path / "cases" / "same" / "vulnerable.hex").write_text(left)
    (tmp_path / "cases" / "same" / "guarded.hex").write_text(left)
    (tmp_path / "manifest.json").write_text(_json.dumps({"corpus": "t", "cases": [
        {"name": "good", "target": "cases/good", "classes": ["divergence"],
         "runner": "evm-fuzz",
         "files": {"vulnerable": "vulnerable.hex", "guarded": "guarded.hex"}},
        {"name": "same", "target": "cases/same", "classes": ["divergence"],
         "runner": "evm-fuzz", "control": True, "control_of": "good",
         "files": {"vulnerable": "vulnerable.hex", "guarded": "guarded.hex"}},
    ]}))
    corpus, cases = load_corpus(tmp_path)
    result = run_bench(cases, [], root=tmp_path, corpus=corpus)
    rows = {s.engine: s for s in result.scores}
    assert rows["evm-fuzz"].hits == 1 and rows["evm-fuzz"].misses == 0
    assert rows["evm-fuzz"].false_positives == 0
    assert result.controls == 1 and result.controls_clean == 1


def test_an_unknown_runner_is_an_error_not_a_silent_skip(tmp_path):
    import json as _json

    (tmp_path / "x").mkdir()
    (tmp_path / "manifest.json").write_text(_json.dumps({"cases": [
        {"name": "x", "target": "x", "classes": ["c"], "runner": "imaginary"}]}))
    corpus, cases = load_corpus(tmp_path)
    result = run_bench(cases, [], root=tmp_path, corpus=corpus)
    # The case is recorded as an error and names the missing runner -- it is not
    # counted as a pass, a miss or a clean case.
    assert result.per_case and result.per_case[0].get("error")
    assert "imaginary" in result.notes[0]


# -- health series -------------------------------------------------------- #
def test_a_probe_is_recorded_and_read_back(tmp_path):
    sample = eng_health.sample_from_rows(
        [{"engine": "semgrep", "state": "INSTALLED", "version": "1.0"},
         {"engine": "codeql", "state": "MISSING", "version": "", "detail": "no cli"}])
    path = eng_health.record(sample, path=tmp_path / "h.jsonl")
    samples = eng_health.history(path=path)
    assert len(samples) == 1
    assert samples[0].engines["codeql"]["detail"] == "no cli"


def test_a_move_into_an_unusable_state_is_a_regression_with_its_timestamp(tmp_path):
    good = eng_health.sample_from_rows([{"engine": "a", "state": "INSTALLED"}])
    bad = eng_health.sample_from_rows([{"engine": "a", "state": "MISSING"}])
    good.at = "2026-01-01T00:00:00Z"
    bad.at = "2026-01-02T00:00:00Z"
    moves = eng_health.transitions(good, bad)
    assert moves == [{"engine": "a", "kind": "REGRESSED", "from": "INSTALLED",
                      "to": "MISSING", "detail": "", "version": ""}]
    assert eng_health.regressions([good, bad])[0]["at"] == "2026-01-02T00:00:00Z"
    back = eng_health.sample_from_rows([{"engine": "a", "state": "INSTALLED"}])
    assert eng_health.transitions(bad, back)[0]["kind"] == "RECOVERED"


def test_appearing_and_vanishing_engines_are_registry_moves_not_health_claims():
    before = eng_health.sample_from_rows([{"engine": "a", "state": "INSTALLED"}])
    after = eng_health.sample_from_rows([{"engine": "b", "state": "INSTALLED"}])
    kinds = {m["engine"]: m["kind"] for m in eng_health.transitions(before, after)}
    assert kinds == {"a": "VANISHED", "b": "NEW"}


def test_a_torn_line_is_skipped_rather_than_guessed(tmp_path):
    path = tmp_path / "h.jsonl"
    path.write_text('{"at": "t1", "engines": {"a": {"state": "INSTALLED"}}}\n'
                    '{"at": "t2", "engines": \n')
    assert len(eng_health.history(path=path)) == 1
