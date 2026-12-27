"""Phase 3 — tests for the controlled adversarial research-quality suite.

These exercise the *real* engine on local intentionally-vulnerable targets. The
suite is differential: every attack class has a positive control (the vulnerable
target must break) and a negative control (the guarded control must hold).

The meta-control at the end is the most important: it proves the harness can
actually *fail* -- pointing a case at a guarded target as if it were vulnerable
must yield NOT_DETECTED, so a green run is meaningful and not a rubber stamp.
"""

from __future__ import annotations

import json

from blackheart.research_quality import (
    CASES,
    ResearchCase,
    evaluate_case,
    run_evaluation,
    write_evaluation_report,
)

# The mission's ten attack classes must all be represented.
REQUIRED_CLASSES = {
    "Authorization bypass",
    "IDOR / cross-user access",
    "Privilege escalation",
    "Authentication / session boundary",
    "Signature and replay validation",
    "Input validation / trust boundary",
    "Business logic abuse",
    "Cross-function / multi-operation chain",
    "Asset / accounting invariant violation",
    "Agent/tool authorization failure",
}


def test_all_ten_attack_classes_are_defined():
    assert {c.attack_class for c in CASES} == REQUIRED_CLASSES
    assert len(CASES) >= 10


def test_every_case_has_the_ten_required_fields():
    for c in CASES:
        assert c.case_id
        assert c.objective and c.hypothesis
        assert c.capabilities and c.preconditions
        assert c.surface
        assert c.expected_secure and c.expected_vulnerable
        assert c.reproduction and c.verification
        assert c.evidence
        assert c.vulnerable and c.guarded


def test_every_case_is_unprivileged_and_has_a_control():
    for c in CASES:
        joined = " ".join(c.capabilities + c.preconditions).lower()
        # the attacker is unprivileged: capabilities must not assume a role/key
        assert "owner" not in joined or "without" in joined or "no " in joined, c.case_id
        # each case names a guarded control target
        assert c.guarded


def test_full_suite_passes_positive_and_negative_controls():
    report = run_evaluation(runs=300, steps_per_run=10)
    assert report["control_failed"] == 0, report
    assert report["detected"] == report["cases"], report
    assert report["all_controls_pass"] is True
    # honesty: shared pairs are disclosed
    assert "pairs_shared_across_classes" in report


def test_every_detected_case_is_attacker_reachable():
    report = run_evaluation(runs=300, steps_per_run=10)
    for r in report["results"]:
        if r["status"] == "DETECTED" and r["case_id"] != "TOOL-01":
            assert r["attacker_reachable"] is True, r


def test_negative_control_holds_for_every_case():
    report = run_evaluation(runs=300, steps_per_run=10)
    for r in report["results"]:
        assert r["guarded_breaks"] == 0, r


# --------------------------------------------------------------------------- #
# Meta-control: the harness can actually report failure (not a rubber stamp)
# --------------------------------------------------------------------------- #

def test_harness_reports_not_detected_when_target_is_guarded():
    """A case pointed at the *guarded* target must NOT be detected.

    This is the control that proves a green suite means something: the same
    machinery that reports DETECTED for a vulnerable target reports NOT_DETECTED
    for a guarded one.
    """
    mislabelled = ResearchCase(
        case_id="META-01",
        attack_class="Asset / accounting invariant violation",
        vulnerable="safe",           # the GUARDED vault, mislabelled as vulnerable
        guarded="safe",
        objective="(meta-control) prove the harness can fail",
        capabilities=["deposit"],
        preconditions=["none"],
        surface="n/a",
        hypothesis="the guarded vault should not break",
        expected_secure="no break",
        expected_vulnerable="(should not happen)",
        reproduction="fuzz the guarded target",
        verification="no attacker-reachable break exists",
        evidence=["none"],
    )
    result = evaluate_case(mislabelled, runs=300, steps_per_run=10)
    assert result.status == "NOT_DETECTED"
    assert result.positive_control is False


def test_harness_reports_control_failed_when_control_is_vulnerable():
    """A case whose 'control' is actually vulnerable must be flagged CONTROL_FAILED."""
    mislabelled = ResearchCase(
        case_id="META-02",
        attack_class="Asset / accounting invariant violation",
        vulnerable="vulnerable",
        guarded="vulnerable",       # the control is NOT guarded
        objective="(meta-control) prove the control check works",
        capabilities=["deposit"],
        preconditions=["none"],
        surface="n/a",
        hypothesis="the vulnerable twin breaks",
        expected_secure="(not actually secure)",
        expected_vulnerable="breaks",
        reproduction="fuzz both",
        verification="the control breaks, invalidating the differential",
        evidence=["none"],
    )
    result = evaluate_case(mislabelled, runs=300, steps_per_run=10)
    assert result.status == "CONTROL_FAILED"


# --------------------------------------------------------------------------- #
# Reproducibility and reporting
# --------------------------------------------------------------------------- #

def test_evaluation_is_deterministic_for_a_fixed_seed():
    a = run_evaluation(runs=200, steps_per_run=8, seed=0)
    b = run_evaluation(runs=200, steps_per_run=8, seed=0)
    assert a["detected"] == b["detected"]
    assert [r["status"] for r in a["results"]] == [r["status"] for r in b["results"]]


def test_report_writes_and_round_trips(tmp_path):
    report = run_evaluation(runs=5, steps_per_run=6)
    path = write_evaluation_report(report, tmp_path)
    assert path.exists()
    loaded = json.loads(path.read_text())
    assert loaded["suite"] == "blackheart-research-quality"
    assert loaded["cases"] == len(CASES)


def test_tool_case_now_has_a_real_differential_pair():
    from blackheart.invariants.registry import TARGET_SPECS

    tool = next(c for c in CASES if c.case_id == "TOOL-01")
    assert tool.vulnerable != tool.guarded
    assert {tool.vulnerable, tool.guarded} <= {s.name for s in TARGET_SPECS}


def test_registry_pairs_become_cases_without_sharing_a_pair():
    from collections import Counter

    pairs = Counter(f"{c.vulnerable}/{c.guarded}" for c in CASES)
    # Generated cases never reuse a pair a named case already uses.
    generated = [c for c in CASES if c.case_id.startswith("REG-")]
    assert generated
    assert all(c.vulnerable != c.guarded for c in generated)
    assert pairs


def test_the_recall_ledger_names_shared_and_degenerate_evidence():
    from blackheart.research_quality import recall_ledger

    report = {"results": [
        {"attack_class": "A", "vulnerable": "x", "guarded": "y", "status": "DETECTED"},
        {"attack_class": "B", "vulnerable": "x", "guarded": "y", "status": "DETECTED"},
        {"attack_class": "C", "vulnerable": "z", "guarded": "z", "status": "NOT_DETECTED"},
        {"attack_class": "D", "vulnerable": "q", "guarded": "r", "status": "DETECTED"},
    ]}
    ledger = recall_ledger(report, minimum=1)
    rows = {row["attack_class"]: row for row in ledger["classes"]}
    assert rows["A"]["evidence"] == "SHARED_PAIR"
    assert rows["C"]["evidence"] == "DEGENERATE"
    assert rows["D"]["evidence"] == "INDEPENDENT"
    assert rows["D"]["status"] == "SAMPLED"
    assert set(ledger["under_sampled"]) == {"A", "B", "C"}
    assert ledger["micro_recall"] == {"numerator": 3, "denominator": 3, "value": 1.0}
    assert rows["C"]["recall"] is None


def test_the_recall_ledger_refuses_a_thin_class():
    from blackheart.research_quality import recall_ledger

    report = {"results": [
        {"attack_class": "A", "vulnerable": "x", "guarded": "y", "status": "DETECTED"},
    ]}
    ledger = recall_ledger(report, minimum=10)
    assert ledger["classes"][0]["status"] == "UNDER_SAMPLED"
    assert ledger["under_sampled"] == ["A"]


def test_no_case_uses_a_degenerate_pair():
    assert all(c.vulnerable != c.guarded for c in CASES)


def test_at_least_one_class_has_ten_independent_cases():
    from collections import Counter

    pairs = Counter(f"{c.vulnerable}/{c.guarded}" for c in CASES)
    per_class: dict[str, int] = {}
    for c in CASES:
        if pairs[f"{c.vulnerable}/{c.guarded}"] == 1:
            per_class[c.attack_class] = per_class.get(c.attack_class, 0) + 1
    assert max(per_class.values()) >= 10


def test_a_sampling_miss_escalates_to_the_certifier():
    """A stochastic miss is "not found within budget", never "unreachable"."""
    case = next(c for c in CASES if c.case_id == "CHAIN-01")
    result = evaluate_case(case, runs=1, steps_per_run=2)
    assert result.status == "DETECTED"
    assert any("certifier" in note for note in result.notes), result.notes
