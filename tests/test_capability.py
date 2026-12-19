"""Acceptance bar for the capability statement.

The capability matrix is only worth having if it cannot quietly inflate itself.
These tests pin the honest answer (no, it cannot find a payable bug unaided),
require every capability to carry evidence and a limitation, require the
diagnosis to keep both a fixed and an open gap, and require the three hard gaps
that cost the last three missions to stay named.
"""

from __future__ import annotations

import json
import subprocess
import sys

from blackheart import capability


def test_the_headline_answer_is_no():
    payload = capability.as_dict()
    assert payload["can_find_payable_bug_unaided"] is False
    assert "Partially capable" in payload["verdict"]


def test_every_capability_has_a_status_evidence_and_a_limitation():
    for cap in capability.CAPABILITIES:
        assert cap.status in capability.STATUSES, cap.name
        assert cap.what_it_does
        assert cap.evidence
        assert cap.limitation


def test_ingestion_and_flags_are_claimed_as_yes():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    assert by_name["source-ingestion"].status == "yes"
    assert by_name["candidate-weakness-flags"].status == "yes"


def test_the_hard_gaps_stay_named_and_no_gap_is_dressed_up():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    # The two gaps the ingest work narrowed are honestly "partial", not "yes".
    assert by_name["solidity-execution"].status == "partial"
    assert by_name["model-synthesis-from-source"].status == "partial"
    # `blackheart deployed` reads real deployment facts, so "no" was itself a
    # stale claim. It is "partial", and the limitation must still name what it
    # cannot do: a status upgrade may not quietly drop the remaining gap.
    assert by_name["deployment-truth"].status == "partial"
    assert "verified source" in by_name["deployment-truth"].limitation
    # The decompiler recovers a closed surface and the AMM prices one venue, so
    # both are "partial" -- and each limitation must still name what is missing.
    assert by_name["closed-source-components"].status == "partial"
    assert "semantics" in by_name["closed-source-components"].limitation
    assert by_name["economic-simulation-of-external-venues"].status == "partial"
    assert "order-book" in by_name["economic-simulation-of-external-venues"].limitation.lower()


def test_new_environments_are_claimed_with_their_limits():
    """A new capability may be "yes" only with a limitation that names its blind spot."""
    by_name = {c.name: c for c in capability.CAPABILITIES}
    for name in ("rust-substrate-ingestion", "assumption-interrogation"):
        cap = by_name[name]
        assert cap.status == "yes", name
        assert cap.evidence, name
        assert cap.limitation, name
    assert "does not expand macros" in by_name["rust-substrate-ingestion"].limitation
    assert "never a proof" in by_name["assumption-interrogation"].limitation


def test_diagnosis_keeps_both_fixed_and_open_items():
    statuses = {d.status for d in capability.DIAGNOSIS}
    assert "fixed" in statuses
    assert "open" in statuses
    for d in capability.DIAGNOSIS:
        assert d.gap and d.impact and d.fix


def test_markdown_carries_the_same_answer():
    md = capability.render_markdown()
    assert "Can it find a payable bug unaided? **No.**" in md


def test_the_language_count_matches_the_scan_packs():
    """A capability summary that undercounts its own packs is a false limit."""
    from blackheart.scan.packs import SUPPORTED_LANGUAGES

    text = capability.as_dict()["verdict"] + capability.render_markdown()
    assert f"{len(SUPPORTED_LANGUAGES)} languages" in text


def test_cli_capability_matches_the_module():
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "capability", "--json"],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["can_find_payable_bug_unaided"] is False
    assert len(payload["capabilities"]) == len(capability.CAPABILITIES)
    assert len(payload["diagnosis"]) == len(capability.DIAGNOSIS)


def test_the_new_depth_is_claimed_with_its_remaining_blind_spot():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    assert by_name["witness-to-poc"].status == "partial"
    assert "does not compile" in by_name["witness-to-poc"].limitation
    assert by_name["storage-layout-diff"].status == "yes"
    assert "does not fetch" in by_name["storage-layout-diff"].limitation
    assert by_name["symbolic-256-bit-arithmetic"].status == "partial"
    assert "MUL" in by_name["symbolic-256-bit-arithmetic"].limitation


def test_source_symbolic_reachability_is_claimed_with_its_limit():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    cap = by_name["source-symbolic-reachability"]
    assert cap.status == "partial"
    assert "symbolic mapping key" in cap.limitation
    assert "budget" in cap.limitation


def test_sarif_interchange_is_claimed_with_its_limit():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    cap = by_name["sarif-interchange"]
    assert cap.status == "yes"
    assert "presentation hint" in cap.limitation
    assert "properties" in cap.limitation


def test_incremental_baseline_is_claimed_with_its_limit():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    cap = by_name["incremental-baseline"]
    assert cap.status == "yes"
    assert "moved root-cause line" in cap.limitation
    assert "ingest flags" in cap.limitation


def test_the_new_execution_and_minimization_depth_is_claimed_honestly():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    assert by_name["witness-poc-execution"].status == "partial"
    assert "forge" in by_name["witness-poc-execution"].limitation
    assert by_name["calldata-minimization"].status == "yes"
    assert "not a proven minimal" in by_name["calldata-minimization"].limitation


def test_close_the_loop_is_claimed_with_its_limit():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    cap = by_name["verified-source-to-finding"]
    assert cap.status == "partial"
    assert "model-level" in cap.limitation
    assert "guarded control" in cap.limitation
    assert "severity is unrated" in cap.limitation


def test_the_closure_depth_is_claimed_with_its_remaining_blind_spot():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    for name in ("cross-contract-callgraph-inference", "deployment-planning",
                 "semantic-equivalence-checks", "live-market-data",
                 "multi-invariant-source-poc", "deployment-truth-join",
                 "deployment-binding"):
        assert by_name[name].status == "partial", name
        assert by_name[name].limitation, name
    assert "semantic equivalence" in by_name["deployment-binding"].limitation
    assert "three shapes" in by_name["generated-invariant-tests"].limitation
    assert "refused rather than fabricated" in by_name[
        "multi-contract-composition"].what_it_does
    assert "UNMODELLED" in by_name["multi-contract-composition"].limitation
    assert "bounded call stack" in by_name["multi-contract-composition"].limitation
    assert "default is source-regex" in by_name[
        "cross-contract-callgraph-inference"].limitation
    assert "V3" in by_name["live-market-data"].limitation
    for name in ("distributed-lease-queue", "local-reviewer-model"):
        assert by_name[name].status == "yes", name
        assert by_name[name].limitation, name


def test_capability_claims_do_not_go_stale_after_a_feature_lands():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    assert "Only `conservation" not in by_name["source-level-foundry-poc"].limitation
    assert "not inferred from external calls" not in by_name[
        "multi-contract-composition"].limitation
    assert "no live reserves" not in by_name["market-ordering-economics"].limitation
    assert "no distributed scheduler or worker leases" not in by_name[
        "bounded-parallel-corpus"].limitation
    assert "there is no order book" not in by_name["amm-venue-simulation"].limitation
    assert "Conditional effects are split" in by_name[
        "source-symbolic-reachability"].what_it_does


def test_model_coverage_is_claimed_with_its_remaining_blind_spot():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    cap = by_name["model-coverage-contract"]
    assert cap.status == "partial"
    assert "function-level" in cap.limitation
    assert "hand-written" in cap.limitation
    assert "EXTERNAL" in cap.limitation


def test_the_new_analysis_and_execution_depth_is_claimed_honestly():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    assert by_name["whole-program-taint"].status == "partial"
    assert "lead" in by_name["whole-program-taint"].limitation
    assert by_name["real-evm-execution"].status == "partial"
    assert "local fallback" in by_name["real-evm-execution"].limitation
    assert by_name["smt-path-conditions"].status == "partial"
    assert "optional" in by_name["smt-path-conditions"].limitation
    assert by_name["witness-source-trace"].status == "yes"
    assert "ambiguous" in by_name["witness-source-trace"].limitation
    assert by_name["pipeline-ci-artifacts"].status == "yes"
    assert "findings" in by_name["pipeline-ci-artifacts"].limitation


def test_distinct_engine_verification_is_claimed_with_its_opt_in_limit():
    by_name = {c.name: c for c in capability.CAPABILITIES}
    cap = by_name["distinct-engine-verification"]
    assert cap.status == "partial"
    assert "opt-in" in cap.limitation
    assert "REPRODUCED" in cap.limitation


def test_in_engine_compile_and_completed_harness_are_claimed():
    """B1/B2: the statement may not keep claiming a human compiles and completes."""
    by_name = {c.name: c for c in capability.CAPABILITIES}
    execution = by_name["solidity-execution"]
    assert "standard-JSON" in execution.what_it_does
    assert "skeleton a human completes" not in execution.limitation
    assert "NO_COMPILER" in execution.limitation
    poc = by_name["source-level-foundry-poc"].limitation
    assert "never inferred" not in poc
    assert "INCOMPLETE" in poc


def test_the_widened_statement_forms_are_claimed_as_modelled():
    """B3: the three forms are modelled; the two-implementation ambiguity stays named."""
    limitation = next(c for c in capability.CAPABILITIES
                      if c.name == "model-synthesis-from-source").limitation
    for form in ("mapping-to-struct", "arrays of structs", "base-typed receiver"):
        assert form in limitation
    assert "two concrete implementations" in limitation


def test_the_report_triage_gate_is_claimed_with_its_limit():
    """A report path is output; the gate is the filter, and it is stated as one."""
    by_name = {c.name: c for c in capability.CAPABILITIES}
    cap = by_name["report-triage-gate"]
    assert cap.status == "yes"
    assert "CONFIRMED" in cap.what_it_does
    assert "--draft" in cap.limitation
    assert "cannot make an unconfirmed lead true" in cap.limitation


def test_the_measured_benchmark_sentence_matches_the_recorded_scorecard():
    """The one-line recall claim is bound to the committed scorecard, not prose.

    ``MEASUREMENT[0]`` is the number a reader takes as "what it scored on code it
    did not write". If it can drift from the artifact the benchmark wrote, the
    honest answer becomes a claim again. So: recompute the split from the recorded
    per-case rows and require the sentence to state exactly those figures.
    """
    import json
    from pathlib import Path

    from blackheart.capability import MEASUREMENT

    # The scorecard itself is run output and git-ignored; `results.json` is the
    # committed projection of the same run, so this check works on a clean
    # checkout instead of silently passing because the file is absent.
    evidence = json.loads(
        (Path(__file__).resolve().parents[1] / "benchmarks/historical/results.json")
        .read_text(encoding="utf-8"))
    rows = evidence["cases"]

    def recall(rows):
        vul = [r for r in rows if not r.get("expect_safe")]
        return sum(1 for r in vul if r["outcome"] == "HIT"), len(vul)

    hits, vulnerable = recall(rows)
    controls = [r for r in rows if r.get("expect_safe")]
    clean = sum(1 for r in controls if r["outcome"] == "CONTROL_CLEAN")
    false_positives = sum(1 for r in controls if r["outcome"] == "FALSE_POSITIVE")
    by_kind = {}
    for kind in sorted({r["kind"] for r in rows}):
        by_kind[kind] = recall([r for r in rows if r["kind"] == kind])

    sentence = MEASUREMENT[0]
    assert f"{hits} of {vulnerable} vulnerable cases reproduced" in sentence
    for kind, (khits, kvul) in by_kind.items():
        assert f"{kind} {khits} of {kvul}" in sentence, (kind, sentence)
    assert f"{clean} of {len(controls)} patched controls clean" in sentence
    assert f"{false_positives} false positive" in sentence
    assert len(rows) == 15, "the evidence covers the whole pinned corpus"


def test_the_modelled_category_count_is_read_from_the_ledger():
    """`30 of 30` is a claim about the registry, so it must be computed from it.

    A hand-written count survives the change that invalidates it: add an objective
    category with no vulnerable/guarded model and the sentence would still say the
    engine models all of them. Derived from `coverage_summary()`, the sentence
    moves with the ledger, and the two can be compared.
    """
    from blackheart.capability import _model_coverage_sentence, as_dict
    from blackheart.invariants.coverage import coverage_summary

    summary = coverage_summary()
    sentence = _model_coverage_sentence()
    assert (f"{summary['modelled']} of {summary['categories']} objective "
            "categories") in sentence
    assert sentence in as_dict()["verdict"]
    # The ledger's own honesty rule: modelled means an executable pair exists,
    # so the count can never exceed the categories it claims.
    assert summary["modelled"] <= summary["categories"]
    assert summary["modelled"] + summary["unmodelled"] + summary["prose_only"] \
        == summary["categories"]


def test_metamorphic_is_claimed_with_its_measured_recall():
    """A new engine that is not in the honest answer is a missing answer.

    The metamorphic engine shipped without a capability entry, so the statement
    understated what the tool does. The claim is only honest if its measured
    numbers are the ones the registry actually produces, so the sweep is re-run
    here and compared with the text.
    """
    from blackheart.capability import CAPABILITIES
    from blackheart.invariants.registry import differential_pairs, make_target
    from blackheart.metamorphic import LEAD, run_metamorphic
    from blackheart.toolchain.enforce import self_test_authority

    claim = [c for c in CAPABILITIES if c.name == "metamorphic-equivalence"]
    assert claim, "the metamorphic engine is not in the capability statement"
    entry = claim[0]
    assert entry.status == "yes"

    pairs = differential_pairs()
    leads, guarded_leads = [], 0
    for vulnerable, guarded in pairs:
        with self_test_authority(vulnerable):
            if run_metamorphic(make_target(vulnerable)).verdict == LEAD:
                leads.append(vulnerable)
        with self_test_authority(guarded):
            if run_metamorphic(make_target(guarded)).verdict == LEAD:
                guarded_leads += 1
    assert set(leads) == {"rounding-precision", "threshold-signing",
                          "valuation-inconsistency"}
    assert guarded_leads == 0
    assert guarded_leads == 0
    assert f"{len(leads)} of {len(pairs)}" in entry.limitation
    assert f"0 of {len(pairs)}" in entry.limitation
    assert "never a finding" in entry.limitation


def test_the_dao_gap_count_in_the_sentence_matches_the_recorded_run():
    """The named gap is a measurement too, so it is read from the same run.

    The sentence says how many reachable items the DAO leaves outside the model.
    That number moves every time a receiver is resolved, and a stale figure is a
    claim about work that was not done. The per-case row in ``results.json``
    carries the count the run actually produced, so the two are compared -- and
    when the model is complete the sentence must say so and name what is left.
    """
    import json
    import re
    from pathlib import Path

    from blackheart.capability import MEASUREMENT

    rows = json.loads(
        (Path(__file__).resolve().parents[1] / "benchmarks/historical/results.json")
        .read_text(encoding="utf-8"))["cases"]
    dao = next(r for r in rows if r["id"] == "dao-2016-reentrancy")
    if dao["model_complete"]:
        count = 0
    else:
        match = re.search(r"(\d+) reachable item\(s\)", dao.get("reason") or "")
        assert match is not None, dao.get("reason")
        count = match.group(1)
    assert f"DAO: {count} reachable items outside the model" in MEASUREMENT[0]
    assert dao["outcome"] in MEASUREMENT[0]
    # A complete model that still misses must name the wall in the same breath.
    if dao["model_complete"] and dao["outcome"] != "HIT":
        assert "constructor" in MEASUREMENT[0]
