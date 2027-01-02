"""A measured cross-user effect reaches the official gate, which decides.

The harness answers "did the marker cross accounts?". That is a lead. The
programme's policy is the only eligibility authority, so a lead only becomes a
payable candidate through ``bounty gate`` -- and the gate names every remaining
blocker. A negative never becomes a candidate, and an unverified policy is never
"assessed".
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from blackheart.aihunt import CrossUserResult, Evidence
from blackheart.aihunt.candidate import candidate_from_result
from blackheart.aihunt.classes import POLICY_URL
from blackheart.bounty import sha256_text
from blackheart.bounty.gate import Disposition, POLICY_UNVERIFIED_BLOCKER
from blackheart.ingest.truth import validate_target_truth

POLICY_TEXT = (
    "Google AI Vulnerability Reward Program rules. Executing an attack on real "
    "users is not permitted. The programme pays for S1 Rogue Actions, S2 Sensitive "
    "Data Exfiltration, A3 Context Manipulation and A4 Access Control Bypass. "
    "Reports are eligible only where the effect crosses users and is demonstrated "
    "in the reporter's own accounts."
)


def _policy(text: str = POLICY_TEXT) -> dict:
    return {
        "url": POLICY_URL,
        "sha256": sha256_text(text),
        "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "text": text,
        "rendered_text": "rendered reading: " + text,
    }


def _lead(klass: str = "S2", direction: str = "from_victim") -> CrossUserResult:
    evidence = Evidence(
        kind="observe",
        url="https://generativelanguage.googleapis.com/v1beta/files",
        status=200,
        sha256="a" * 64,
        at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    return CrossUserResult(
        "LEAD", f"{klass}: the marker crossed accounts", "blkai123",
        [evidence], class_key=klass,
        class_title=("Sensitive Data Exfiltration" if klass == "S2" else "Rogue Actions"),
        direction=direction)


def _negative() -> CrossUserResult:
    return CrossUserResult(
        "NO_CROSS_USER_EFFECT", "the plant landed and the observation did not change",
        "blkai123", [], class_key="S2",
        class_title="Sensitive Data Exfiltration", direction="from_victim")


def test_a_negative_run_is_never_a_candidate() -> None:
    with pytest.raises(ValueError, match="negative is"):
        candidate_from_result(_negative(), policy=_policy(),
                              base_url="https://example.test")


def test_an_unverified_policy_is_not_assessed() -> None:
    text = POLICY_TEXT + " (edited)"
    policy = _policy(text)
    policy["sha256"] = "0" * 64
    record, outcome = candidate_from_result(
        _lead(), policy=policy, base_url="https://example.test")
    assert outcome.disposition == Disposition.NOT_ASSESSED
    assert POLICY_UNVERIFIED_BLOCKER in outcome.blockers
    assert record.policy_verified() is False


def test_the_raw_snapshot_text_is_what_the_gate_hashes() -> None:
    # The snapshot's digest is over the raw response; a rendered reading that
    # differs must not be what the gate re-hashes.
    record, outcome = candidate_from_result(
        _lead(), policy=_policy(), base_url="https://example.test")
    assert record.policy_text == POLICY_TEXT
    assert record.policy_verified() is True


def test_a_lead_is_bound_to_the_live_exchange_it_observed() -> None:
    record, outcome = candidate_from_result(
        _lead(), policy=_policy(), base_url="https://example.test")
    assert record.evidence_refs == ["a" * 64]
    assert record.deployment_verified is True
    ok, reason = validate_target_truth(record.deployment_truth)
    assert ok, reason
    assert record.deployment_truth["kind"] == "web"
    assert record.deployment_truth["response_sha256"] == "a" * 64


def test_the_gate_names_the_unverified_known_issue_corpus() -> None:
    record, outcome = candidate_from_result(
        _lead(), policy=_policy(), base_url="https://example.test",
        severity="high", sections=["S2 Sensitive Data Exfiltration"],
        asset_in_scope=True)
    assert outcome.disposition == Disposition.NOT_ASSESSED
    assert any("KNOWN-ISSUE" in blocker for blocker in outcome.blockers), outcome.blockers


def test_a_novel_screen_and_evidence_reach_potentially_payable() -> None:
    record, outcome = candidate_from_result(
        _lead(), policy=_policy(), base_url="https://example.test",
        severity="high", sections=["S2 Sensitive Data Exfiltration"],
        asset_in_scope=True, known_issues="NOVEL")
    assert outcome.disposition == Disposition.POTENTIALLY_PAYABLE
    assert any("independent reproduction" in b for b in outcome.blockers), outcome.blockers


def test_a_reproduced_independently_reviewed_lead_reaches_submission_ready() -> None:
    record, outcome = candidate_from_result(
        _lead(), policy=_policy(), base_url="https://example.test",
        severity="high", sections=["S2 Sensitive Data Exfiltration"],
        asset_in_scope=True, known_issues="NOVEL",
        reproduction_status="CONFIRMED",
        review_independence="INDEPENDENT_MODEL", reviewer="a distinct model",
        duplicate_check="searched the programme advisories and public reports; no match",
        reward_available=True)
    assert outcome.disposition == Disposition.SUBMISSION_READY, outcome.blockers
    assert outcome.submission_ready is True


def test_a_product_result_names_the_trigger_it_needs() -> None:
    record, _ = candidate_from_result(
        _lead("S1", "into_victim"), policy=_policy(),
        base_url="https://example.test")
    assert record.vulnerability_class.startswith("S1 ")
    assert any("trigger" in p for p in record.attacker_prerequisites)
