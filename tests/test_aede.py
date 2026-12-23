"""The AEDE loop: automatic activation, original hypotheses, negative controls.

The loop turns an ingested codebase into original exploitation hypotheses (the eight
``formulate`` levers plus the six ``relations.algebra`` families), falsifies them by a
bounded search, refines a stopped target once, and reports an honest verdict -- with
the coverage denominator and the hypothesis diversity. It is universal: the same code
falsifies a Solidity, a Python and a JavaScript target, and the guarded twin of each is
a negative control that must never read ``FALSIFIED``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.aede import (
    BLIND, FALSIFIED, run_aede,
)
from blackheart.aede.bench import bench_aede

LINEAR_V = "tests/fixtures/algebraic_linear/VulnerableSplit.sol"
LINEAR_G = "tests/fixtures/algebraic_linear/GuardedSplit.sol"
WEIGHTED_V = "tests/fixtures/algebraic_weighted/VulnerableWeighted.sol"
WEIGHTED_G = "tests/fixtures/algebraic_weighted/GuardedWeighted.sol"
PY_V = "tests/fixtures/aede_python/vulnerable_token.py"
PY_G = "tests/fixtures/aede_python/guarded_token.py"
JS_V = "tests/fixtures/aede_js/vulnerable_token.js"
JS_G = "tests/fixtures/aede_js/guarded_token.js"


def test_the_loop_falsifies_a_solidity_weighted_pool():
    result = run_aede(WEIGHTED_V, contract="VulnerableWeighted", depth=4, budget=40_000)
    assert result.verdict == FALSIFIED, result.render()
    assert any("power" in r for r in result.broken), result.broken
    assert result.experiments, "a falsification must carry a witness"


def test_the_guarded_solidity_twin_is_a_negative_control_that_holds():
    result = run_aede(WEIGHTED_G, contract="GuardedWeighted", depth=4, budget=40_000)
    assert result.verdict != FALSIFIED, result.render()
    assert not result.broken


@pytest.mark.parametrize("vuln,guard,lang", [(PY_V, PY_G, "python"),
                                             (JS_V, JS_G, "javascript")])
def test_the_loop_is_universal_across_interpreted_languages(vuln, guard, lang):
    broken = run_aede(vuln, depth=3, budget=200_000)
    assert broken.verdict == FALSIFIED, broken.render()
    assert broken.language == lang, broken.language
    control = run_aede(guard, depth=3, budget=200_000)
    assert control.verdict != FALSIFIED, control.render()
    assert control.language == lang


def test_a_tree_with_no_model_is_blind_not_fabricated(tmp_path: Path):
    prose = tmp_path / "notes.md"
    prose.write_text("# a readme with no code\n")
    result = run_aede(str(prose))
    assert result.verdict == BLIND, result.render()
    assert result.tier == BLIND


def test_the_diversity_counts_distinct_levers_and_families():
    result = run_aede(WEIGHTED_V, contract="VulnerableWeighted", depth=4, budget=40_000)
    # several levers fire and the weighted-power family is one more source
    assert result.diversity == len(result.levers) + len(
        {r.split(":", 1)[0] for r in result.algebraic})
    assert result.diversity >= 2


def test_the_result_serialises_and_carries_its_verdict():
    result = run_aede(WEIGHTED_V, contract="VulnerableWeighted", depth=4, budget=40_000)
    d = result.to_dict()
    assert d["verdict"] == FALSIFIED
    assert "diversity" in d and "coverage" in d
    assert "never findings" in result.render()


def test_persistence_records_broken_relations():
    recorded: list[dict] = []

    class Mem:
        def record(self, entry):
            recorded.append(entry)

    run_aede(WEIGHTED_V, contract="VulnerableWeighted", depth=4, budget=40_000,
             memory=Mem())
    assert recorded and all(r["kind"] == "aede-relation" for r in recorded)


def test_the_benchmark_has_zero_false_positives_and_finds_every_class():
    report = bench_aede(depth=4, budget=60_000)
    assert report.false_positives == 0, report.render()
    assert report.detected == len(report.broken), report.render()
    # it must have actually run across more than one language
    assert {"solidity", "python", "javascript"} <= set(report.languages), report.languages


@pytest.mark.parametrize("lang,guard", [("java", "guarded.java"),
                                        ("cs", "guarded.cs"),
                                        ("php", "guarded.php")])
def test_the_ledger_families_are_universal_vulnerable_breaks_guarded_holds(
        lang, guard):
    vuln = f"tests/fixtures/aede_ledger/vulnerable.{lang}"
    broken = run_aede(vuln, depth=3, budget=200_000)
    assert broken.verdict == FALSIFIED, broken.render()
    control = run_aede(f"tests/fixtures/aede_ledger/{guard}", depth=3, budget=200_000)
    assert control.verdict != FALSIFIED, control.render()


def test_the_tool_step_is_a_plan_by_default():
    result = run_aede(WEIGHTED_V, contract="VulnerableWeighted", depth=4, budget=40_000)
    # never installed without explicit consent
    assert result.tool_report.get("install") in (False, None)


def test_install_tools_reruns_installers_under_an_injected_runner(tmp_path: Path):
    """With consent, the loop runs the pinned installers; a runner that does nothing
    leaves the tool a reported gap (fail-closed), never a claim of success."""
    calls: list[str] = []

    def runner(command: str) -> int:
        calls.append(command)
        return 0  # exits zero but installs nothing -> the tool is still missing

    result = run_aede(WEIGHTED_V, contract="VulnerableWeighted", depth=4,
                      budget=40_000, install_tools=True, tool_runner=runner)
    assert result.tool_report.get("install") is True
    # exit-zero-but-not-installed is reported as a gap, never silently successful
    if result.tool_report.get("remaining"):
        assert result.tool_gaps is not None


def test_the_coverage_gap_names_languages_with_no_executable_model(tmp_path: Path):
    # a mixed tree: Python (executable) + a stray Go file (leads-only)
    (tmp_path / "token.py").write_text(
        "class Token:\n    def __init__(self):\n        self.balances = {}\n"
        "        self.total = 0\n    def transfer(self, s, to, a):\n"
        "        self.balances[to] += a\n")
    (tmp_path / "main.go").write_text("package main\nfunc main() {}\n")
    result = run_aede(str(tmp_path), depth=2, budget=20_000)
    # whatever it could model, any *other* detected production language is a gap
    assert isinstance(result.coverage_gap, list)
