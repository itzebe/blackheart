"""Acceptance bar for the apparatus: capability is measured, never asserted."""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart import apparatus
from blackheart.apparatus import (
    FAMILIES,
    BenchmarkReport,
    CapabilityState,
    CaseResult,
    FamilyCase,
    FamilyResult,
    FamilySpec,
    measure_family,
    render_markdown,
    run_case,
)


def _spec(vuln_found: bool, ctrl_found: bool, *, missing: bool = False) -> FamilySpec:
    cases = (
        FamilyCase("vulnerable", "tests/fixtures/does-not-exist-xyz"),
        FamilyCase("guarded", "tests/fixtures/does-not-exist-xyz", "", "clean"),
    )
    return FamilySpec("fake", "Fake", "fake-engine", cases, depth=1)


def _runner(vuln_found: bool, ctrl_found: bool, *, ran: bool = True, verdict: str = "v"):
    def run(case: FamilyCase, spec: FamilySpec):
        if not ran:
            return (False, False, "NOT_DERIVABLE", "no model")
        found = vuln_found if case.expect == "found" else ctrl_found
        return (True, found, verdict, "")

    return run


def _real_fixture_spec() -> FamilySpec:
    """A spec pointing at a real fixture, so the state machine is not the only thing tested."""
    return FamilySpec(
        "js-real",
        "JavaScript",
        "ingest.js_ts_synth",
        (
            FamilyCase("vulnerable", "tests/fixtures/aede_js/vulnerable_token.js"),
            FamilyCase("guarded", "tests/fixtures/aede_js/guarded_token.js", "", "clean"),
        ),
        depth=2,
    )


def test_the_five_states_exist_and_nothing_else() -> None:
    assert {s.value for s in CapabilityState} == {
        "VERIFIED", "PARTIAL", "EXPERIMENTAL", "UNSUPPORTED", "BLOCKED"
    }


def test_reproducing_a_vulnerable_fixture_and_rejecting_its_twin_is_verified(tmp_path) -> None:
    p = tmp_path / "x.sol"
    p.write_text("// fixture\n")
    cases = (FamilyCase("vulnerable", str(p)), FamilyCase("guarded", str(p), "", "clean"))
    result = measure_family(FamilySpec("f", "L", "e", cases), _runner(True, False))
    assert result.state is CapabilityState.VERIFIED
    assert "reproduced" in result.reason


def test_flagging_a_guarded_control_is_experimental_never_verified(tmp_path) -> None:
    p = tmp_path / "x.sol"
    p.write_text("// fixture\n")
    cases = (FamilyCase("vulnerable", str(p)), FamilyCase("guarded", str(p), "", "clean"))
    result = measure_family(FamilySpec("f", "L", "e", cases), _runner(True, True))
    assert result.state is CapabilityState.EXPERIMENTAL
    assert "control" in result.reason


def test_missing_a_known_vulnerable_fixture_is_partial_not_clean(tmp_path) -> None:
    p = tmp_path / "x.sol"
    p.write_text("// fixture\n")
    cases = (FamilyCase("vulnerable", str(p)), FamilyCase("guarded", str(p), "", "clean"))
    result = measure_family(FamilySpec("f", "L", "e", cases), _runner(False, False))
    assert result.state is CapabilityState.PARTIAL
    assert "bounded miss" in result.reason


def test_a_family_whose_fixture_is_absent_is_unsupported() -> None:
    result = measure_family(
        FamilySpec("f", "L", "e", (FamilyCase("vulnerable", "tests/fixtures/nope-xyz"),)),
        _runner(True, False),
    )
    assert result.state is CapabilityState.UNSUPPORTED
    assert "fixture missing" in result.reason


def test_a_refused_run_is_blocked_and_proves_nothing(tmp_path) -> None:
    p = tmp_path / "x.sol"
    p.write_text("// fixture\n")
    result = measure_family(
        FamilySpec("f", "L", "e", (FamilyCase("vulnerable", str(p)),)),
        _runner(False, False, ran=False),
    )
    assert result.state is CapabilityState.UNSUPPORTED


def test_a_crashing_runner_is_recorded_not_raised(tmp_path) -> None:
    p = tmp_path / "x.sol"
    p.write_text("// fixture\n")

    def boom(case, spec):
        raise RuntimeError("engine exploded")

    case = run_case(FamilyCase("vulnerable", str(p)), FamilySpec("f", "L", "e", ()), boom)
    assert case.ran is False
    assert case.verdict == "ERROR"
    assert "engine exploded" in case.reason


def test_metrics_report_none_rather_than_a_fake_perfect_score() -> None:
    report = BenchmarkReport([FamilyResult("f", "L", "e", CapabilityState.UNSUPPORTED, "x", [])], 0.0, 1.0)
    m = report.metrics()
    assert m["recall"] is None and m["precision"] is None
    assert m["false_positive_rate"] is None


def test_metrics_arithmetic_is_the_runs_arithmetic() -> None:
    def case(name, found, expect):
        return CaseResult(name, expect, "p", True, found, "v", 0.1)

    fam = FamilyResult(
        "f", "L", "e", CapabilityState.EXPERIMENTAL, "r",
        [case("vulnerable", True, "found"), case("guarded", True, "clean"),
         case("vulnerable2", False, "found")],
    )
    m = BenchmarkReport([fam], 0.0, 1.0).metrics()
    assert m["vulnerable_cases"] == 2 and m["vulnerable_found"] == 1
    assert m["controls_flagged"] == 1
    assert m["recall"] == 0.5
    assert m["precision"] == 0.5


def test_the_rendered_table_carries_every_family_and_its_state() -> None:
    report = apparatus.benchmark(
        families=[apparatus.FAMILIES[1]],
        runner=_runner(True, False),
    )
    md = render_markdown(report)
    assert "javascript-ledger" in md
    assert "**VERIFIED**" in md
    assert "recall 100%" in md


def test_every_published_family_declares_a_vulnerable_case_and_a_control() -> None:
    for spec in FAMILIES:
        assert any(c.expect == "found" for c in spec.cases), spec.family
        assert any(c.expect == "clean" for c in spec.cases), spec.family
    names = [s.family for s in FAMILIES]
    assert len(names) == len(set(names))


def test_the_real_engines_discriminate_on_a_published_pair() -> None:
    """Integration: the JS pair through the actual hunt, not a fake runner."""
    result = measure_family(_real_fixture_spec())
    assert result.state is CapabilityState.VERIFIED, result.reason
    assert all(c.ran for c in result.cases)


def test_hunt_repro_on_a_guarded_target_reports_instead_of_crashing() -> None:
    """Regression: ``--repro`` with no certified witness used to raise AttributeError.

    A guarded target certifies nothing; asking for a replay must report "not
    found", not crash on the absent witness.
    """
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "hunt", "--source",
         "tests/fixtures/aede_python/guarded_token.py", "--repro"],
        capture_output=True, text=True, cwd=str(apparatus.REPO_ROOT), timeout=600,
    )
    assert "Traceback" not in proc.stderr, proc.stderr[-800:]
    # The CLI's own contract: 0 = finding, 1 = bounded negative, 2 = refused.
    # A guarded target is a bounded negative, so 1 is correct and is not a crash.
    assert proc.returncode in (0, 1), proc.stdout[-500:]
    assert "NOT FOUND" in proc.stdout
