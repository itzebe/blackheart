"""The recall benchmark: its arithmetic, and the crash it found on real code.

The scorecard is only worth the honesty of its classification, so most of these
tests are about the boundaries: a truncated search is not a clean result, a
witness against the wrong contract is not a hit, and a patched twin that reports
a violation is not a pass.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from blackheart.assurance.certify import build_alphabet
from blackheart.benchmark import Case, Outcome, classify, load_manifest, run_case

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "benchmarks" / "historical" / "manifest.json"


def _case(**kw) -> Case:
    base = dict(id="c", title="c", klass="reentrancy", contract="Bank",
                expect_contracts=("Bank",))
    base.update(kw)
    return Case(**base)


def _result(status: str, invariant: str = "", *, certificate=None,
            coverage=None, reasons=None) -> SimpleNamespace:
    return SimpleNamespace(status=status, invariant_id=invariant,
                           certificate=certificate or {},
                           model_coverage=coverage or {"complete": True},
                           reasons=reasons or [])


# --------------------------------------------------------------------------- #
# The manifest
# --------------------------------------------------------------------------- #

def test_the_shipped_manifest_loads_and_pins_every_remote_case():
    cases = load_manifest(MANIFEST)
    assert len(cases) >= 10
    for case in cases:
        if case.source:
            assert (MANIFEST.parent / case.source).exists(), case.id
        else:
            assert case.repo.startswith("https://") and len(case.commit) == 40, case.id
    kinds = {c.kind for c in cases}
    assert {"historical", "training"} <= kinds


def test_a_duplicate_id_is_rejected(tmp_path):
    payload = {"cases": [{"id": "x", "contract": "A", "source": "src"},
                         {"id": "x", "contract": "B", "source": "src"}]}
    path = tmp_path / "m.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match="duplicate"):
        load_manifest(path)


def test_a_case_with_no_source_and_no_pin_is_rejected(tmp_path):
    payload = {"cases": [{"id": "x", "contract": "A"}]}
    path = tmp_path / "m.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match="pinned commit"):
        load_manifest(path)


# --------------------------------------------------------------------------- #
# The classification
# --------------------------------------------------------------------------- #

def test_a_witness_against_the_case_contract_is_a_hit():
    outcome, _ = classify(_result("REPRODUCED", "Bank:outflow:IERC20"), _case())
    assert outcome is Outcome.HIT


def test_a_witness_against_another_contract_is_not_a_hit():
    outcome, reason = classify(_result("REPRODUCED", "Token:conservation"), _case())
    assert outcome is Outcome.HIT_ELSEWHERE
    assert "Token:conservation" in reason


def test_a_truncated_search_is_never_a_clean_result():
    result = _result("NO_VIOLATION",
                     certificate={"truncated_reason": "sequence budget exhausted"})
    outcome, reason = classify(result, _case())
    assert outcome is Outcome.BUDGET_EXHAUSTED
    assert "budget" in reason


def test_an_incomplete_model_is_reported_as_unmodelled_not_clean():
    result = _result("NO_VIOLATION",
                     coverage={"complete": False, "reason": "balanceOf unmodelled"})
    outcome, reason = classify(result, _case())
    assert outcome is Outcome.UNMODELLED
    assert "balanceOf" in reason


def test_a_clean_run_on_a_patched_twin_is_the_control_working_not_a_hit():
    # This test used to assert ``Outcome.HIT``: a clean control was counted as a
    # reproduced vulnerability, which inflated the source benchmark's recall
    # ("10 of 13 cases reproduced" included three clean controls).
    outcome, reason = classify(_result("NO_VIOLATION"), _case(expect_safe=True))
    assert outcome is Outcome.CONTROL_CLEAN
    assert "stayed clean" in reason


def test_a_violation_in_a_patched_twin_is_not_a_pass():
    outcome, reason = classify(_result("REPRODUCED", "Bank:outflow:IERC20"),
                               _case(expect_safe=True))
    assert outcome is Outcome.FALSE_POSITIVE
    assert "patched twin" in reason


# --------------------------------------------------------------------------- #
# The crash this benchmark found: an array parameter made the alphabet unhashable
# --------------------------------------------------------------------------- #

def test_an_array_parameter_does_not_crash_the_alphabet():
    op = SimpleNamespace(name="enterMarkets",
                         actors=["attacker"],
                         param_domain={"markets": [["0xaa", "0xbb"], ["0xcc"]]})
    target = SimpleNamespace(ops=lambda: [op])
    alphabet = build_alphabet(target, max_assignments=8)
    assert alphabet
    markets = [e.params["markets"] for e in alphabet]
    # Both declared arrays are covered, and a repeated assignment is not repeated.
    assert ["0xaa", "0xbb"] in markets and ["0xcc"] in markets
    assert len(markets) == len({tuple(m) for m in markets})


# --------------------------------------------------------------------------- #
# One real run, on a local training case
# --------------------------------------------------------------------------- #

def test_a_local_training_case_is_reproduced_end_to_end(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"cases": [{
        "id": "bank",
        "title": "historical-corpus bank",
        "class": "reentrancy",
        "kind": "training",
        "source": str(REPO_ROOT / "harnesses" / "historical-corpus" / "src"),
        "contract": "VulnerableBank",
        "protocol": True,
        "max_depth": 3,
        "expect_contracts": ["VulnerableBank"],
    }]}))
    case = load_manifest(manifest)[0]
    result = run_case(case, tmp_path, workdir=tmp_path / "run")
    assert result.outcome is Outcome.HIT, result.reason
    assert result.invariant_id.startswith("VulnerableBank")
    assert result.steps >= 1


def test_a_case_whose_pinned_source_lacks_the_incident_is_invalid_not_a_miss(tmp_path):
    """A patched or mispinned source is not an engine recall miss."""
    from blackheart.benchmark.corpus import Case, Outcome, Scorecard
    from blackheart.benchmark.run import run_case

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(
        "contract Vault { uint256 public x; function set(uint256 v) external { x = v; } }",
        encoding="utf-8",
    )
    case = Case(
        id="stub", title="stub", klass="reentrancy", contract="Vault",
        source="src", expect_function="splitDAO",
    )
    result = run_case(case, tmp_path)
    assert result.outcome is Outcome.INVALID_SOURCE, result.reason
    assert "splitDAO" in result.reason
    scorecard = Scorecard(results=[result])
    assert scorecard.invalid == 1
    assert scorecard.valid_total == 0


def test_model_scorecard_covers_at_least_ten_valid_historical_cases():
    """The model-level denominator is real: every case has a vulnerable/patched pair."""
    from blackheart.benchmark.model import run_model_benchmark

    scorecard = run_model_benchmark()
    assert scorecard.valid_cases >= 10
    assert scorecard.false_positives == 0
    assert scorecard.recall >= 0.8
    assert scorecard.meets_target


def test_model_scorecard_excludes_a_reference_case_with_no_model():
    """A documented case with no executable model is not counted as a pass."""
    from blackheart.benchmark.model import run_model_benchmark
    from blackheart.discovery.corpus import corpus, modelled_cases

    scorecard = run_model_benchmark()
    assert scorecard.valid_cases == len(modelled_cases())
    assert scorecard.valid_cases < len(corpus())


def test_benchmark_model_cli_reports_the_model_scorecard(capsys):
    from blackheart import cli

    assert cli.main(["benchmark", "model", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid_cases"] >= 10
    assert payload["false_positives"] == 0
    assert payload["meets_target"] is True


def test_a_case_carries_a_time_budget_through_the_manifest(tmp_path):
    case = _case(time_budget=30.0)
    assert case.to_dict()["time_budget"] == 30.0
    manifest = tmp_path / "m.json"
    manifest.write_text(json.dumps({"cases": [
        {"id": "c", "contract": "Bank", "source": "x.sol", "time_budget": 30}
    ]}), encoding="utf-8")
    assert load_manifest(manifest)[0].time_budget == 30.0


def test_a_time_budgeted_run_does_not_start_the_unbounded_fallback():
    from blackheart.pipeline import (
        PipelineConfig, _certificate_truncation, _portfolio_fallback,
    )

    class _Cert:
        truncated_reason = "sequence cap reached"
        complete_to_depth = 0
        complete_for_all_depths = False

    config = PipelineConfig(max_depth=4, time_budget=1.0)
    assert _certificate_truncation(_Cert(), config)
    assert _portfolio_fallback(None, config, None, _Cert()) is None


def test_the_scorecard_counts_hits_over_vulnerable_cases_and_controls_separately():
    from blackheart.benchmark.corpus import CaseResult, Scorecard

    def row(outcome, expect_safe):
        return CaseResult(case=_case(expect_safe=expect_safe), outcome=outcome)

    card = Scorecard(results=[
        row(Outcome.HIT, False), row(Outcome.UNMODELLED, False),
        row(Outcome.CONTROL_CLEAN, True), row(Outcome.FALSE_POSITIVE, True),
    ])
    assert card.vulnerable_total == 2
    assert card.control_total == 2
    assert card.hits == 1
    assert card.controls_clean == 1
    assert card.false_positives == 1
    assert card.recall == 0.5
    assert card.to_dict()["controls_clean"] == 1


def test_recall_is_reported_per_kind_not_as_one_blended_number():
    """Training and historical cases are counted apart, and the report says so.

    Finding a bug in a target the tool was tuned on is not evidence of
    generalisation, so a single blended recall must never be the only figure a
    reader can see. The split is in the machine-readable card and in the
    rendered report.
    """
    from blackheart.benchmark.corpus import CaseResult, Scorecard
    from blackheart.benchmark.run import render_markdown

    def row(outcome, expect_safe, kind):
        return CaseResult(case=_case(expect_safe=expect_safe, kind=kind),
                          outcome=outcome)

    card = Scorecard(results=[
        row(Outcome.HIT, False, "historical"),
        row(Outcome.UNMODELLED, False, "historical"),
        row(Outcome.HIT, False, "training"),
        row(Outcome.CONTROL_CLEAN, True, "training"),
    ])
    assert card.by_kind() == {"historical": {"vulnerable": 2, "hits": 1},
                             "training": {"vulnerable": 1, "hits": 1}}
    assert card.to_dict()["by_kind"]["historical"]["hits"] == 1
    # A control is a control, not a vulnerable case in either kind.
    assert sum(v["vulnerable"] for v in card.by_kind().values()) == 3

    report = render_markdown(card, title="t")
    assert "By kind: historical 1/2; training 1/1" in report


def test_a_run_writes_the_committed_evidence_beside_the_scorecard(tmp_path):
    """The claim's evidence must be committable, so it is written, not derived by hand.

    A scorecard is run output and git-ignored. `results.json` is the same run
    projected to one row per case without timings, which is what a reader (and
    `test_capability`) checks the published recall sentence against.
    """
    import json

    from blackheart.benchmark.corpus import CaseResult, Scorecard
    from blackheart.benchmark.run import write_scorecard

    card = Scorecard(results=[
        CaseResult(case=_case(id="v", kind="historical"), outcome=Outcome.HIT,
                   invariant_id="Bank:ether:solvency:balanceOf"),
        CaseResult(case=_case(id="c", kind="training", expect_safe=True),
                   outcome=Outcome.CONTROL_CLEAN),
    ])
    evidence = tmp_path / "results.json"
    write_scorecard(card, json_path=tmp_path / "scorecard.json",
                    evidence_path=evidence)
    payload = json.loads(evidence.read_text())
    assert [r["id"] for r in payload["cases"]] == ["v", "c"]
    assert payload["cases"][0]["expect_safe"] is False
    assert payload["cases"][1]["expect_safe"] is True
    assert payload["cases"][0]["invariant_id"] == "Bank:ether:solvency:balanceOf"
    assert "seconds" not in payload["cases"][0]


def test_a_narrowed_run_leaves_the_committed_evidence_alone(tmp_path, monkeypatch):
    """`--only` must not replace the whole-corpus evidence with a subset.

    `results.json` is what `test_capability` checks the published recall sentence
    against. A narrowed run that overwrote it would silently weaken that check to
    whatever subset happened to be run last, so the projection is written only
    for a run that covered every case in the manifest.
    """
    from blackheart import benchmark, cli
    from blackheart.benchmark.corpus import CaseResult, Scorecard

    cases = [_case(id="a", kind="historical"),
             _case(id="b", kind="historical", expect_safe=True)]
    monkeypatch.setattr(benchmark, "load_manifest", lambda path: list(cases))
    monkeypatch.setattr(
        benchmark, "run_all",
        lambda selected, root, progress=True, **_kw: Scorecard(results=[
            CaseResult(case=c, outcome=(Outcome.HIT if not c.expect_safe
                                        else Outcome.CONTROL_CLEAN))
            for c in selected]))
    (tmp_path / "manifest.json").write_text("[]", encoding="utf-8")
    evidence = tmp_path / "results.json"
    sentinel = {"cases": [{"id": "a"}, {"id": "b"}]}
    evidence.write_text(json.dumps(sentinel), encoding="utf-8")

    assert cli.main(["benchmark", "run", "--root", str(tmp_path),
                     "--only", "a"]) == 0
    assert json.loads(evidence.read_text()) == sentinel
    assert (tmp_path / "scorecard.json").exists()


def test_a_run_narrates_each_case_before_it_starts(tmp_path, capsys):
    """A killed run must name the case it died on, and stdout must stay JSON.

    The Compound case on a 7.9 GB machine was OOM-killed (exit 137) and the log
    held only the fetch listing, because a case was reported only after it
    finished. The start line is the evidence a kill leaves behind.
    """
    from blackheart.benchmark import run as bench_run

    seen: list[str] = []

    def fake_run_case(case, root, *, workdir=None):
        seen.append(case.id)
        raise KeyboardInterrupt("the host killed this case")

    original = bench_run.run_case
    bench_run.run_case = fake_run_case
    try:
        with pytest.raises(KeyboardInterrupt):
            bench_run.run_all([_case(id="killed-case")], tmp_path, progress=True,
                              stream=sys.stderr, isolate=False)
    finally:
        bench_run.run_case = original

    assert seen == ["killed-case"]
    captured = capsys.readouterr()
    assert "killed-case" in captured.err and "running" in captured.err, captured.err
    assert captured.out == "", "a machine-readable run keeps stdout pure"


def test_a_case_the_host_kills_is_a_recorded_verdict(tmp_path):
    """A killed case is HOST_KILLED with its signal, and the run continues.

    Measured on the execution machine: the Cream case reached 7.8 GB of a 7.9 GB
    host and was OOM-killed, and the whole scorecard died with it -- one case
    produced no verdict for any of the fifteen. The isolation is the fix, so the
    test kills a real child process rather than pretending to.
    """
    from blackheart.benchmark import run as bench_run

    killer = "import os, signal, sys\nos.kill(os.getpid(), signal.SIGKILL)\n"
    case = _case(id="killed")
    result = bench_run._isolated_run(case, tmp_path, None, program=killer)

    assert result.case.id == "killed"
    assert result.outcome is Outcome.HOST_KILLED, result
    assert "signal 9" in result.reason, result.reason
    assert "not a miss" in result.reason


def test_a_worker_that_dies_without_a_verdict_is_an_error_not_a_hit(tmp_path):
    from blackheart.benchmark import run as bench_run

    crasher = "import sys\nsys.stderr.write('boom\\n')\nsys.exit(3)\n"
    result = bench_run._isolated_run(_case(id="crash"), tmp_path, None, program=crasher)

    assert result.outcome is Outcome.ERROR, result
    assert "exited 3" in result.reason and "boom" in result.reason, result.reason


def test_the_run_reports_every_case_even_when_one_is_killed(tmp_path):
    """One case's death must not cost the others their verdict."""
    from blackheart.benchmark import run as bench_run
    from blackheart.benchmark.corpus import CaseResult

    cases = [_case(id="good"), _case(id="killed")]
    original = bench_run.run_case

    def fake_run_case(case, root, *, workdir=None):
        return CaseResult(case, Outcome.HIT, reason="reproduced")

    bench_run.run_case = fake_run_case
    try:
        scorecard = bench_run.run_all(cases, tmp_path, isolate=False)
    finally:
        bench_run.run_case = original

    assert [r.case.id for r in scorecard.results] == ["good", "killed"]
    assert scorecard.hits == 2


def test_a_case_that_declares_no_wall_clock_still_gets_one(monkeypatch, tmp_path):
    """An unbounded case must not hold the whole scorecard hostage.

    Measured on the execution machine (2027-01-01): `dvdf-unstoppable` declares a
    3,000,000-sequence budget and no time budget, and ran 42 minutes with no
    verdict. A case with no declared clock now gets the corpus default, and a
    case that *does* declare one keeps it -- a default must never widen a bound
    its author chose.
    """
    from blackheart.benchmark import run as bench
    seen = []

    def fake_pipeline(config):
        seen.append(config.time_budget)
        return _result("NO_VIOLATION")

    monkeypatch.setattr(bench, "run_source_pipeline", fake_pipeline)
    monkeypatch.setattr(bench, "fetch_case", lambda case, root: tmp_path)
    monkeypatch.setattr(bench, "_missing_expected_function", lambda *a: "")

    bench.run_case(_case(id="no-clock"), tmp_path)
    bench.run_case(_case(id="own-clock", time_budget=120), tmp_path)

    assert seen[0] == bench.DEFAULT_CASE_TIME_BUDGET
    assert seen[1] == 120.0
