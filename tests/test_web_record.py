"""A web lead becomes a gate-compatible finding record, and never a free CONFIRMED.

The web service truth record is the analogue of a deployment binding: it proves
the live service answered the reproduction. These tests pin that it is accepted
for a web record, refused for a contract record, and that confirmation still
needs evidence and an independent review.
"""

from __future__ import annotations

from blackheart.bounty import gate as bounty_gate
from blackheart.findings import FindingRepository, FindingVerdict
from blackheart.ingest.truth import (
    validate_deployment_truth,
    validate_target_truth,
    validate_web_service_truth,
)
from blackheart.liveness import DeploymentLiveness, classify_deployment_truth
from blackheart.models import ReviewIndependence
from blackheart.web.probe import WebProbeResult
from blackheart.web.record import (
    finding_from_web_result,
    record_web_results,
    web_service_truth,
)


def _lead() -> WebProbeResult:
    return WebProbeResult(
        "reflected-xss", "https://app.example/search?q=x", True, 200, True,
        "payload reflected verbatim (unescaped)", "<svg/onload=blk>",
        body=b"<html><svg/onload=blk></html>")


def test_the_web_truth_record_is_live_and_target_aware():
    truth = web_service_truth(
        "https://app.example/search?q=x", "ev-1", status=200,
        body=b"<html>hi</html>", authorization="program")
    assert classify_deployment_truth(truth)[0] == DeploymentLiveness.LIVE.value
    assert validate_web_service_truth(truth)[0] is True
    assert validate_target_truth(truth)[0] is True
    # A web record is not a contract binding, and a contract record is not web.
    assert validate_deployment_truth(truth)[0] is False
    contract = {"status": "SOURCE_VERIFIED", "address": "0xabc", "chain_id": 1}
    assert validate_web_service_truth(contract)[0] is False
    assert bounty_gate.validate_target_truth is validate_target_truth


def test_a_truth_record_without_evidence_or_a_body_hash_is_refused():
    assert validate_web_service_truth({"kind": "web", "status": "WEB_SERVICE_VERIFIED",
                                       "url": "https://a.example", "method": "GET",
                                       "response_status": 200, "observed_at": "t"})[0] is False
    assert validate_web_service_truth({"kind": "web", "status": "WEB_SERVICE_VERIFIED",
                                       "url": "https://a.example", "method": "GET",
                                       "response_status": 200, "observed_at": "t",
                                       "response_sha256": "x"})[0] is False


def test_a_lead_with_a_victim_path_is_a_candidate_and_a_bare_mechanism_is_informational():
    candidate = finding_from_web_result(
        _lead(), target="https://app.example", evidence_id="ev-1",
        authorization="program", victim_path="a user who opens the crafted link")
    assert candidate.record is not None
    assert candidate.record.status == FindingVerdict.UNCONFIRMED.value
    assert candidate.record.deployment_status == "LIVE"
    assert candidate.record.category == "info-disclosure"
    assert candidate.record.cwe == "CWE-79"
    assert candidate.record.evidence_ids == ["ev-1"]

    bare = finding_from_web_result(
        _lead(), target="https://app.example", evidence_id="ev-1")
    assert bare.record.status == FindingVerdict.INFORMATIONAL.value


def test_a_clean_probe_is_not_recorded():
    clean = WebProbeResult("reflected-xss", "https://app.example", True, 200, False)
    outcome = finding_from_web_result(
        clean, target="https://app.example", evidence_id="ev-1")
    assert outcome.record is None
    assert "no vulnerable behaviour" in outcome.reason


def test_a_lead_without_evidence_is_refused_rather_than_recorded(tmp_path):
    repo = FindingRepository(str(tmp_path / "findings"), "findings")
    outcomes = record_web_results(
        repo, [_lead()], target="https://app.example", evidence_ids={})
    assert outcomes[0].record is None
    assert "no evidence id" in outcomes[0].reason
    assert repo.all() == []


def test_the_record_reaches_the_repository_and_confirms_only_with_review(tmp_path):
    repo = FindingRepository(str(tmp_path / "findings"), "findings")
    lead = _lead()
    outcomes = record_web_results(
        repo, [lead], target="https://app.example", evidence_ids={id(lead): "ev-1"})
    record = outcomes[0].record
    assert record is not None
    stored = repo.get(record.finding_id)
    assert stored is not None

    assert stored.confirm() is False
    stored.verification_result = "independently reproduced by a second request harness"
    stored.reviewer = "reviewer-model"
    stored.review_independence = ReviewIndependence.INDEPENDENT_MODEL.value
    assert stored.confirm() is True


def test_a_disclosure_names_the_owner_as_the_victim_without_a_third_party():
    """A disclosure's victim is whoever the data belongs to; no third party is invented."""
    exposed = WebProbeResult(
        "exposed-file", "https://app.example/.git/config", True, 200, True,
        "git configuration is served without authentication", "signature '[core]'",
        body=b"[core]\n")
    candidate = finding_from_web_result(
        exposed, target="https://app.example", evidence_id="ev-1")
    assert candidate.triage.verdict == "FINDING_CANDIDATE"
    assert candidate.record.status == FindingVerdict.UNCONFIRMED.value
    assert "service owner" in candidate.record.consequences


def test_the_truth_record_hashes_the_response_the_result_carried(tmp_path):
    """An empty-body hash on a 36-byte response is a truth record that proves nothing."""
    repo = FindingRepository(str(tmp_path / "findings"), "findings")
    lead = _lead()
    outcomes = record_web_results(
        repo, [lead], target="https://app.example", evidence_ids={id(lead): "ev-1"})
    truth = outcomes[0].record.deployment_truth
    import hashlib
    assert truth["response_sha256"] == hashlib.sha256(lead.body).hexdigest()
    assert truth["response_sha256"] != hashlib.sha256(b"").hexdigest()
