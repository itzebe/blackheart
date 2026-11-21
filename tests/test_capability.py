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


def test_the_hard_gaps_stay_named_and_only_deployment_truth_is_fully_open():
    by_name = {c.name: c.status for c in capability.CAPABILITIES}
    # The two gaps the ingest work narrowed are honestly "partial", not "yes".
    assert by_name["solidity-execution"] == "partial"
    assert by_name["model-synthesis-from-source"] == "partial"
    # This one is still entirely absent and must not be dressed up.
    assert by_name["deployment-truth"] == "no"


def test_diagnosis_keeps_both_fixed_and_open_items():
    statuses = {d.status for d in capability.DIAGNOSIS}
    assert "fixed" in statuses
    assert "open" in statuses
    for d in capability.DIAGNOSIS:
        assert d.gap and d.impact and d.fix


def test_markdown_carries_the_same_answer():
    md = capability.render_markdown()
    assert "Can it find a payable bug unaided? **No.**" in md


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
